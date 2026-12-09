//! Compile-only stub backend for unported targets (Windows, wasm32) in cross-target CI checks.

#![allow(
    clippy::missing_const_for_fn,
    clippy::unused_self,
    clippy::needless_pass_by_ref_mut
)]

use core::ffi::CStr;
use core::ptr::NonNull;
use core::sync::atomic::AtomicU32;

use crate::args::StartInfo;
use crate::error::OsError;
use crate::os::fs::{FileStat, LeafName, OpenFlags, RenameFlags, ResolveMode, UnlinkFlags};
use crate::os::mem::{MemAdvice, MemProt};
use crate::os::net::{OsSockAddr, SocketDomain, SocketFlags, SocketProtocol, SocketType};
#[cfg(not(target_arch = "wasm32"))]
use crate::os::thread::ThreadStart;
use crate::os::time::ClockId;
#[cfg(not(target_arch = "wasm32"))]
use crate::process::ChildExitStatus;
#[cfg(not(target_arch = "wasm32"))]
use crate::signal::Signal;
use crate::sys::{Fd, PageFaults};
use crate::topology::{SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap};

/// Compile-only linker anchor for unported targets.
///
/// # Safety
///
/// Internal linker anchor only; must never be called directly.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub unsafe extern "C" fn __carbyne_start() -> ! {
    os_exit(101)
}

pub(crate) fn embed_attach() -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) const fn mem_budget() -> Option<usize> {
    None
}

pub(crate) fn os_page_size() -> usize {
    4096
}

pub(crate) fn ensure_page_aligned(_page_size: usize) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn mem_reserve(_len: usize, _prot: MemProt) -> Result<NonNull<u8>, OsError> {
    Err(OsError::unsupported())
}

/// # Safety
///
/// Stub backend; always returns `Unsupported`.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_protect(
    _ptr: NonNull<u8>,
    _len: usize,
    _prot: MemProt,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

/// # Safety
///
/// Stub backend; always returns `Unsupported`.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_advise(
    _ptr: NonNull<u8>,
    _len: usize,
    _advice: MemAdvice,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

/// # Safety
///
/// Stub backend; always returns `Unsupported`.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_lock(
    _ptr: NonNull<u8>,
    _len: usize,
    _on_fault: bool,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

/// # Safety
///
/// Stub backend; always returns `Unsupported`.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_unmap(_ptr: NonNull<u8>, _len: usize) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_page_fault_counts() -> Result<PageFaults, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_close(_fd: Fd) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_read(_fd: Fd, _buf: &mut [u8]) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_write(_fd: Fd, _buf: &[u8]) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_write_all(_fd: Fd, _buf: &[u8]) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_ftruncate(_fd: Fd, _len: u64) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_open_dev_null() -> Result<Fd, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_pipe_cloexec() -> Result<(Fd, Fd), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_pipe_nonblock() -> Result<(Fd, Fd), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_open_at(
    _dir: Option<Fd>,
    _path: &CStr,
    _flags: OpenFlags,
    _resolve: ResolveMode,
    _mode: u32,
) -> Result<Fd, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_mkdir_at(
    _dir: Option<Fd>,
    _name: LeafName<'_>,
    _mode: u32,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_unlink_at(
    _dir: Option<Fd>,
    _name: LeafName<'_>,
    _flags: UnlinkFlags,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_rename_at(
    _old_dir: Option<Fd>,
    _old_name: LeafName<'_>,
    _new_dir: Option<Fd>,
    _new_name: LeafName<'_>,
    _flags: RenameFlags,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_stat_at(_dir: Option<Fd>, _name: LeafName<'_>) -> Result<FileStat, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_fstat(_fd: Fd) -> Result<FileStat, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_symlink_at(
    _target: &CStr,
    _new_dir: Option<Fd>,
    _link: LeafName<'_>,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn temp_dir(_buf: &mut [u8]) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn cache_dir(_buf: &mut [u8]) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn os_abort() -> ! {
    os_exit(101)
}

pub(crate) fn os_exit(_code: i32) -> ! {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::unreachable()
    }

    #[cfg(not(target_arch = "wasm32"))]
    loop {
        core::hint::spin_loop();
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OsClockSource;

impl OsClockSource {
    #[must_use]
    pub(crate) const fn syscall_only() -> Self {
        Self
    }

    #[must_use]
    pub(crate) const fn from_start_info(_start: StartInfo) -> Self {
        Self
    }

    #[must_use]
    pub(crate) const fn uses_vdso(self) -> bool {
        false
    }

    pub(crate) fn now_nanos_os(self, _clock: ClockId) -> Result<u64, OsError> {
        Err(OsError::unsupported())
    }

    pub(crate) fn wall_clock_os(self) -> Result<(i64, u32), OsError> {
        Err(OsError::unsupported())
    }
}

pub(crate) fn clock_now_nanos(_clock: ClockId) -> Result<u64, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn clock_wall() -> Result<(i64, u32), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn entropy_read(_buf: &mut [u8]) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn entropy_fill(_buf: &mut [u8]) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn discover_topology(_config: TopologyConfig) -> TopologyMap {
    SINGLE_SHARD_TOPOLOGY
}

pub(crate) fn wait_on_u32(
    _addr: &AtomicU32,
    _expected: u32,
    _timeout_ns: Option<u64>,
) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn wake_one(_addr: &AtomicU32) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn wake_all(_addr: &AtomicU32) -> Result<usize, OsError> {
    Err(OsError::unsupported())
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub(crate) struct OsThreadHandle;

#[cfg(not(target_arch = "wasm32"))]
impl OsThreadHandle {
    pub(crate) fn join(self) -> Result<(), OsError> {
        Err(OsError::unsupported())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
pub(crate) unsafe fn thread_spawn_on_stack(
    _stack_base: *mut u8,
    _stack_size: usize,
    _tid_slot: &AtomicU32,
    _start: *const ThreadStart,
) -> Result<OsThreadHandle, OsError> {
    Err(OsError::unsupported())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn thread_set_current_name(_name: &CStr) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn thread_current_tid() -> u64 {
    0
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn thread_yield_now() {
    core::hint::spin_loop();
}

pub(crate) fn net_socket(
    _domain: SocketDomain,
    _ty: SocketType,
    _protocol: SocketProtocol,
    _flags: SocketFlags,
) -> Result<Fd, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_set_reuseaddr(_fd: Fd, _enabled: bool) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_set_reuseport(_fd: Fd, _enabled: bool) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_set_v6only(_fd: Fd, _enabled: bool) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_set_nodelay(_fd: Fd, _enabled: bool) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_set_keepalive(_fd: Fd, _enabled: bool) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_set_linger(_fd: Fd, _linger_secs: Option<u16>) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_bind(_fd: Fd, _addr: OsSockAddr) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_connect(_fd: Fd, _addr: OsSockAddr) -> Result<bool, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_listen(_fd: Fd, _backlog: u32) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_local_addr(_fd: Fd) -> Result<OsSockAddr, OsError> {
    Err(OsError::unsupported())
}

pub(crate) fn net_peer_addr(_fd: Fd) -> Result<OsSockAddr, OsError> {
    Err(OsError::unsupported())
}

#[cfg(all(not(target_arch = "wasm32"), not(feature = "hosted")))]
pub(crate) fn signal_send_pid(_pid: u32, _signal: Signal) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

#[cfg(all(not(target_arch = "wasm32"), not(feature = "hosted")))]
pub(crate) fn signal_send_self(_signal: Signal) -> Result<(), OsError> {
    Err(OsError::unsupported())
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub(crate) struct ProcessHandleInner;

#[cfg(not(target_arch = "wasm32"))]
impl ProcessHandleInner {
    pub(crate) const fn pid(&self) -> u32 {
        0
    }

    pub(crate) fn send_signal(&self, _signal: Signal) -> Result<(), OsError> {
        Err(OsError::unsupported())
    }

    pub(crate) fn try_wait(&mut self) -> Result<Option<ChildExitStatus>, OsError> {
        Err(OsError::unsupported())
    }

    pub(crate) fn wait(&mut self) -> Result<ChildExitStatus, OsError> {
        Err(OsError::unsupported())
    }

    pub(crate) fn close_handle(&mut self) {}
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn process_current_pid() -> u32 {
    0
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn process_parent_pid() -> u32 {
    0
}
