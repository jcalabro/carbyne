//! Linux-only OS extensions (`io_uring`, `pidfd`, `execveat`, `CpuSet`, `futex_waitv`,
//! `auxv`, `MAP_HUGETLB`, `signalfd`, `cBPF`, and raw Unix descriptor conversions).

use core::ffi::CStr;
use core::ptr::NonNull;

pub use crate::args::{AuxEntries, AuxEntry, AuxKey, StartInfo};
#[doc(hidden)]
pub use crate::args::{StackArgs, SyntheticAux, SyntheticStackFrame};
use crate::error::OsError;
use crate::imp::linux;
use crate::os::mem::MemProt;
use crate::os::process::ProcessHandle;
use crate::signal::Signal;
use crate::sys::Fd;

pub use crate::process::CStrPtr;
#[doc(hidden)]
pub use linux::__probe_vdso_elf;
pub use linux::RawProcessSpawnSpec;
pub use linux::clone::{
    CLONE_ARGS_SIZE_VER0, CLONE_ARGS_SIZE_VER1, CLONE_ARGS_SIZE_VER2, CLONE_CHILD_CLEARTID,
    CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_PIDFD, CLONE_SETTLS, CLONE_SIGHAND,
    CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, CloneArgs, SigSet, THREAD_CLONE_FLAGS,
    TID_STARTING_SENTINEL,
};
pub use linux::futex::{FUTEX_WAITV_MAX, FUTEX_WAITV_U32_PRIVATE, FutexWaitv, FutexWord};
pub use linux::topology::{CpuSet, CpuSetIter, MAX_CPUS, ReusePortSteer, parse_cpu_list};

/// Explicit Linux `MAP_HUGETLB` page sizes (strictly Linux-only; omitted on Darwin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HugePageSize {
    Explicit2Mb,
    Explicit1Gb,
}

/// Extension trait exposing raw Linux integer file descriptors for OS-specific adapters.
pub trait AsRawFd {
    fn as_raw_fd(&self) -> i32;
}

/// Extension trait constructing handles from raw Linux integer file descriptors.
pub trait FromRawFd: Sized {
    fn from_raw_fd(raw: i32) -> Self;
}

impl AsRawFd for Fd {
    #[inline]
    fn as_raw_fd(&self) -> i32 {
        self.raw_inner()
    }
}

impl FromRawFd for Fd {
    #[inline]
    fn from_raw_fd(raw: i32) -> Self {
        Self::from_raw_inner(raw)
    }
}

/// Exact byte size of a Linux UAPI `struct signalfd_siginfo` record (`128` bytes).
pub const SIGNALFD_SIGINFO_BYTES: usize = 128;

/// Linux `signalfd_siginfo` sender metadata (unavailable on Darwin `EVFILT_SIGNAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinuxSignalInfo {
    pub signal: Signal,
    pub raw_signo: u32,
    pub errno: i32,
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub status: i32,
    pub value_u64: u64,
}

impl LinuxSignalInfo {
    /// Decodes one `128`-byte Linux `struct signalfd_siginfo` record.
    #[must_use]
    #[allow(clippy::similar_names)]
    pub const fn decode_raw(raw: &[u8; SIGNALFD_SIGINFO_BYTES]) -> Option<Self> {
        let raw_signo = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let Some(signal) = Signal::from_linux_signo(raw_signo) else {
            return None;
        };

        let errno = i32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let code = i32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let pid = u32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let uid = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let status = i32::from_ne_bytes([raw[40], raw[41], raw[42], raw[43]]);
        let value_u64 = u64::from_ne_bytes([
            raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
        ]);

        Some(Self {
            signal,
            raw_signo,
            errno,
            code,
            pid,
            uid,
            status,
            value_u64,
        })
    }
}

/// Converts a portable [`Signal`] to its Linux signal number.
#[must_use]
#[inline]
pub const fn signal_to_linux_signo(sig: Signal) -> u32 {
    sig.to_linux_signo()
}

/// Converts a Linux signal number to a portable [`Signal`].
#[must_use]
#[inline]
pub const fn signal_from_linux_signo(signo: u32) -> Option<Signal> {
    Signal::from_linux_signo(signo)
}

/// Converts a portable [`crate::signal::SignalSet`] to a Linux 64-bit [`SigSet`].
#[must_use]
#[inline]
pub const fn sigset_from_signal_set(set: crate::signal::SignalSet) -> SigSet {
    SigSet::from_raw_bits(set.to_linux_bits())
}

#[must_use]
#[inline]
pub fn current_pid() -> u32 {
    linux::current_pid()
}

#[must_use]
#[inline]
pub fn current_tid() -> u32 {
    linux::clone::current_tid()
}

/// Decodes a raw 256-byte Linux `struct statx` buffer into portable [`crate::os::fs::FileStat`].
#[must_use]
#[inline]
pub fn decode_linux_statx_bytes(raw: &[u8]) -> Option<crate::os::fs::FileStat> {
    linux::decode_linux_statx_bytes(raw)
}

/// Translates portable [`crate::os::fs::OpenFlags`] and [`crate::os::fs::ResolveMode`] into
/// Linux `(o_flags, resolve_flags)` for `openat2` / `IORING_OP_OPENAT2`.
#[must_use]
#[inline]
pub const fn translate_open_flags(
    flags: crate::os::fs::OpenFlags,
    resolve: crate::os::fs::ResolveMode,
    fixed_file: bool,
) -> (u64, u64) {
    linux::translate_open_flags(flags, resolve, fixed_file)
}

/// Iterates over the Linux ELF auxiliary vector (`auxv`) captured in [`StartInfo`].
#[must_use]
#[inline]
pub fn auxv(start: &StartInfo) -> AuxEntries<'static> {
    start.aux_entries()
}

/// Looks up an integer value in the Linux ELF auxiliary vector.
#[must_use]
#[inline]
pub fn aux_value(start: &StartInfo, key: AuxKey) -> Option<usize> {
    start.aux_value(key)
}

/// Looks up a pointer value (with intact Strict Provenance) in the Linux ELF auxiliary vector.
#[must_use]
#[inline]
pub fn aux_ptr(start: &StartInfo, key: AuxKey) -> Option<*const u8> {
    start.aux_ptr(key)
}

/// Reserves anonymous memory backed by explicit Linux `MAP_HUGETLB` pages (`2 MiB` or `1 GiB`).
#[inline]
pub fn reserve_hugetlb(
    len: usize,
    prot: MemProt,
    size: HugePageSize,
) -> Result<NonNull<u8>, OsError> {
    linux::mem_reserve_hugetlb(len, prot, size)
}

/// Maps a shared file descriptor (such as an `io_uring` ring mmap offset).
#[cfg(not(miri))]
#[inline]
pub fn mmap_shared_fd(len: usize, fd: Fd, offset: u64) -> Result<NonNull<u8>, OsError> {
    linux::mmap_shared_fd(len, fd, offset).map_err(OsError::from)
}

#[inline]
pub fn get_thread_affinity() -> Result<CpuSet, OsError> {
    linux::topology::get_thread_affinity().map_err(OsError::from)
}

#[inline]
pub fn set_thread_affinity(mask: &CpuSet) -> Result<(), OsError> {
    linux::topology::set_thread_affinity(mask).map_err(OsError::from)
}

#[inline]
pub fn attach_reuseport_cbpf(fd: Fd, steer: ReusePortSteer) -> Result<(), OsError> {
    linux::topology::attach_reuseport_cbpf(fd, steer).map_err(OsError::from)
}

#[inline]
pub fn futex_waitv_nanos(
    waiters: &[FutexWaitv<'_>],
    timeout_ns: Option<u64>,
) -> Result<usize, OsError> {
    linux::futex::futex_waitv_nanos(waiters, timeout_ns).map_err(OsError::from)
}

#[inline]
pub fn eventfd_create() -> Result<Fd, OsError> {
    linux::eventfd_create().map_err(OsError::from)
}

#[inline]
pub fn block_signals(set: SigSet) -> Result<SigSet, OsError> {
    linux::block_signals(set).map_err(OsError::from)
}

#[inline]
pub fn mask_async_signals() -> Result<SigSet, OsError> {
    linux::clone::mask_async_signals().map_err(OsError::from)
}

#[inline]
pub fn restore_sigmask(mask: SigSet) -> Result<(), OsError> {
    linux::clone::restore_sigmask(mask).map_err(OsError::from)
}

#[inline]
pub fn signalfd_open_or_update(existing: Option<Fd>, mask: SigSet) -> Result<Fd, OsError> {
    linux::signalfd_open_or_update(existing, mask).map_err(OsError::from)
}

#[inline]
pub fn send_signal_pid(pid: u32, sig: u32) -> Result<(), OsError> {
    linux::send_signal_pid(pid, sig).map_err(OsError::from)
}

#[inline]
#[allow(clippy::similar_names)]
pub fn send_signal_thread(tgid: u32, tid: u32, sig: u32) -> Result<(), OsError> {
    linux::send_signal_thread(tgid, tid, sig).map_err(OsError::from)
}

#[inline]
pub fn pidfd_send_signal(pidfd: Fd, sig: u32) -> Result<(), OsError> {
    linux::pidfd_send_signal(pidfd, sig).map_err(OsError::from)
}

#[inline]
pub fn waitid_pidfd(
    pidfd: Fd,
    nohang: bool,
) -> Result<Option<crate::process::ChildExitStatus>, OsError> {
    linux::waitid_pidfd(pidfd, nohang).map_err(OsError::from)
}

#[inline]
pub fn spawn_execveat_pidfd(spec: &RawProcessSpawnSpec<'_>) -> Result<(u32, Fd, Fd), OsError> {
    linux::spawn_execveat_pidfd(spec).map_err(OsError::from)
}

#[inline]
pub fn run_in_child_process<F>(child_fn: F) -> Result<crate::process::ChildExitStatus, OsError>
where
    F: FnOnce() -> i32,
{
    linux::clone::run_in_child_process(child_fn).map_err(OsError::from)
}

#[must_use]
#[inline]
pub const fn process_handle_from_pidfd(pid: u32, pidfd: Fd) -> ProcessHandle {
    ProcessHandle::from_linux(pid, pidfd)
}

#[must_use]
#[inline]
pub const fn process_handle_pidfd(handle: &ProcessHandle) -> Fd {
    handle.linux_pidfd()
}

/// Sets the calling thread's kernel timer slack via `prctl(PR_SET_TIMERSLACK, slack_ns)`.
#[inline]
pub fn set_thread_timerslack_ns(slack_ns: u64) -> Result<(), OsError> {
    linux::prctl_set_timerslack(slack_ns)
}

/// Raw Linux `openat2(2)` syscall wrapper; maps `RESOLVE_BENEATH` `EXDEV` escapes to
/// [`crate::error::ErrorKind::NotCapable`].
#[inline]
pub fn openat2_raw(
    dir_fd: i32,
    path: &CStr,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<Fd, OsError> {
    linux::openat2_os(dir_fd, path, flags, mode, resolve)
}

#[cfg(not(miri))]
#[inline]
pub fn mkdirat_raw(dir_fd: i32, path: &CStr, mode: u32) -> Result<(), OsError> {
    linux::mkdirat_raw(dir_fd, path, mode).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn unlinkat_raw(dir_fd: i32, path: &CStr, flags: u32) -> Result<(), OsError> {
    linux::unlinkat_raw(dir_fd, path, flags).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn symlinkat_raw(target: &CStr, new_dir_fd: i32, link: &CStr) -> Result<(), OsError> {
    linux::symlinkat_raw(target, new_dir_fd, link).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn socket_raw(domain: usize, ty: usize, protocol: usize) -> Result<Fd, OsError> {
    linux::socket_raw(domain, ty, protocol).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn setsockopt_raw(fd: Fd, level: usize, optname: usize, val: &[u8]) -> Result<(), OsError> {
    linux::setsockopt_raw(fd, level, optname, val).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn bind_raw(fd: Fd, addr: &[u8]) -> Result<(), OsError> {
    linux::bind_raw(fd, addr).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn listen_raw(fd: Fd, backlog: u32) -> Result<(), OsError> {
    linux::listen_raw(fd, backlog).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn getsockname_raw(fd: Fd, out: &mut [u8]) -> Result<u32, OsError> {
    linux::getsockname_raw(fd, out).map_err(OsError::from)
}

#[cfg(not(miri))]
#[inline]
pub fn getpeername_raw(fd: Fd, out: &mut [u8]) -> Result<u32, OsError> {
    linux::getpeername_raw(fd, out).map_err(OsError::from)
}

/// # Safety
///
/// `params_ptr` must point to a valid writable `io_uring_params` structure.
#[cfg(not(miri))]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn io_uring_setup_raw(entries: u32, params_ptr: *mut u8) -> Result<Fd, OsError> {
    // SAFETY: Forwarded directly to raw Linux `io_uring_setup`.
    unsafe { linux::io_uring_setup_raw(entries, params_ptr) }.map_err(OsError::from)
}

/// # Safety
///
/// `arg` and `argsz` must satisfy Linux `io_uring_enter` ABI requirements for `flags`.
#[cfg(not(miri))]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn io_uring_enter_raw(
    ring_id: u32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    arg: *const u8,
    argsz: usize,
) -> Result<usize, OsError> {
    // SAFETY: Forwarded directly to raw Linux `io_uring_enter`.
    unsafe { linux::io_uring_enter_raw(ring_id, to_submit, min_complete, flags, arg, argsz) }
        .map_err(OsError::from)
}

/// # Safety
///
/// `arg` and `nr_args` must satisfy Linux `io_uring_register` ABI requirements for `opcode`.
#[cfg(not(miri))]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn io_uring_register_raw(
    ring_id: u32,
    opcode: u32,
    arg: *mut u8,
    nr_args: usize,
) -> Result<usize, OsError> {
    // SAFETY: Forwarded directly to raw Linux `io_uring_register`.
    unsafe { linux::io_uring_register_raw(ring_id, opcode, arg, nr_args) }.map_err(OsError::from)
}
