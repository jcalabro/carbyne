use core::ffi::CStr;
use core::sync::atomic::AtomicU32;

use crate::error::OsError;
use crate::imp::active;

/// Raw thread entrypoint invoked on the newly spawned OS thread.
pub type RawThreadEntryFn = extern "C" fn(*mut u8) -> i32;

/// Caller-stored trampoline descriptor (typically embedded in `ThreadControl` on the caller stack)
/// so Darwin `pthread_create` executes `RawThreadEntryFn` with zero heap allocation and exact ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ThreadStart {
    pub entry: RawThreadEntryFn,
    pub arg: *mut u8,
}

/// Opaque OS thread handle returned by [`spawn_on_stack`].
#[derive(Debug)]
pub struct OsThreadHandle {
    inner: active::OsThreadHandle,
}

impl OsThreadHandle {
    /// Synchronously joins the target thread and releases its OS handle.
    #[inline]
    pub fn join(self) -> Result<(), OsError> {
        self.inner.join()
    }
}

/// Spawns an OS thread executing on the caller-owned stack `[stack_base..stack_base + stack_size)`.
///
/// - On Linux, invokes `clone3` (with `CLONE_CHILD_CLEARTID` targeting `tid_slot`).
/// - On Darwin, invokes `pthread_create` with `pthread_attr_setstack` (both `stack_base` and
///   `stack_size` must be multiples of [`crate::os::mem::page_size`]) at `QOS_CLASS_USER_INITIATED`.
///
/// # Safety
///
/// - `[stack_base..stack_base + stack_size)` must be valid writable memory remaining alive until
///   the returned [`OsThreadHandle`] is joined.
/// - `start` and `tid_slot` must remain valid and pinned in memory until the child thread exits.
/// - `start.entry` must be safe to call with `start.arg` on the new OS thread.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn spawn_on_stack(
    stack_base: *mut u8,
    stack_size: usize,
    tid_slot: &AtomicU32,
    start: *const ThreadStart,
) -> Result<OsThreadHandle, OsError> {
    // SAFETY: Caller upholds lifetime and validity of stack, `tid_slot`, and `start`.
    let inner = unsafe { active::thread_spawn_on_stack(stack_base, stack_size, tid_slot, start) }?;
    Ok(OsThreadHandle { inner })
}

/// Sets the calling OS thread's debug name (best-effort truncation to OS limit).
#[inline]
pub fn set_current_name(name: &CStr) -> Result<(), OsError> {
    active::thread_set_current_name(name)
}

/// Returns a numeric identifier for the calling OS thread.
#[must_use]
#[inline]
pub fn current_tid() -> u64 {
    active::thread_current_tid()
}

/// Yields the calling thread's time slice.
#[inline]
pub fn yield_now() {
    active::thread_yield_now();
}
