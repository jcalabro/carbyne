//! Apple Darwin-only OS extensions (`kqueue`/`kevent64`, `QoS`, APFS, sockets, raw descriptors).

pub use crate::args::{AppleStrings, StartInfo};
use crate::error::OsError;
use crate::imp::darwin;
use crate::os::fs::FallocateMode;
use crate::os::net::OsSockAddr;
use crate::sys::Fd;

#[cfg(not(target_os = "ios"))]
pub use darwin::DarwinSpawnSpec;
pub use darwin::{
    Kevent64, MAX_SYSTEM_DNS_ADDRS, SystemDnsAddr, SystemDnsQuery, SystemDnsResult,
    SystemTrustError,
};

pub const EVFILT_READ: i16 = darwin::EVFILT_READ;
pub const EVFILT_WRITE: i16 = darwin::EVFILT_WRITE;
pub const EVFILT_PROC: i16 = darwin::EVFILT_PROC;
pub const EVFILT_SIGNAL: i16 = darwin::EVFILT_SIGNAL;
pub const EVFILT_TIMER: i16 = darwin::EVFILT_TIMER;
pub const EVFILT_USER: i16 = darwin::EVFILT_USER;

pub const EV_ADD: u16 = darwin::EV_ADD;
pub const EV_DELETE: u16 = darwin::EV_DELETE;
pub const EV_ENABLE: u16 = darwin::EV_ENABLE;
pub const EV_DISABLE: u16 = darwin::EV_DISABLE;
pub const EV_ONESHOT: u16 = darwin::EV_ONESHOT;
pub const EV_CLEAR: u16 = darwin::EV_CLEAR;
pub const EV_DISPATCH: u16 = darwin::EV_DISPATCH;
pub const EV_ERROR: u16 = darwin::EV_ERROR;
pub const EV_EOF: u16 = darwin::EV_EOF;

pub const NOTE_TRIGGER: u32 = darwin::NOTE_TRIGGER;
pub const NOTE_NSECONDS: u32 = darwin::NOTE_NSECONDS;
pub const NOTE_CRITICAL: u32 = darwin::NOTE_CRITICAL;
pub const NOTE_LEEWAY: u32 = darwin::NOTE_LEEWAY;
pub const NOTE_EXIT: u32 = darwin::NOTE_EXIT;
pub const NOTE_EXITSTATUS: u32 = darwin::NOTE_EXITSTATUS;

/// Apple Darwin thread Quality-of-Service class (`qos_class_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QosClass {
    UserInteractive,
    UserInitiated,
    Default,
    Utility,
    Background,
}

/// Extension trait exposing raw Darwin integer file descriptors for OS-specific adapters.
pub trait AsRawFd {
    fn as_raw_fd(&self) -> i32;
}

/// Extension trait constructing handles from raw Darwin integer file descriptors.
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

/// Iterates over the `dyld` `apple[]` startup string vector captured in [`StartInfo`].
#[must_use]
#[inline]
pub fn apple_strings(start: &StartInfo) -> AppleStrings<'static> {
    start.darwin_apple_strings()
}

/// Sets the calling thread's Darwin `QoS` class (`pthread_set_qos_class_self_np`).
#[inline]
pub fn set_qos(qos: QosClass) -> Result<(), OsError> {
    darwin::set_current_qos(qos)
}

/// Issues `fcntl(fd, F_BARRIERFSYNC)` (write ordering barrier without media-cache flush).
#[inline]
pub fn barrier_fsync(fd: Fd) -> Result<(), OsError> {
    darwin::barrier_fsync(fd)
}

/// Issues `fcntl(fd, F_FULLFSYNC)` (media-durable flush for files and directories on APFS).
#[inline]
pub fn full_fsync(fd: Fd) -> Result<(), OsError> {
    darwin::full_fsync(fd)
}

#[inline]
pub fn pread(fd: Fd, buf: &mut [u8], offset: u64) -> Result<usize, OsError> {
    darwin::os_pread(fd, buf, offset)
}

#[inline]
pub fn pwrite(fd: Fd, buf: &[u8], offset: u64) -> Result<usize, OsError> {
    darwin::os_pwrite(fd, buf, offset)
}

#[inline]
pub fn preadv(fd: Fd, bufs: &mut [&mut [u8]], offset: u64) -> Result<usize, OsError> {
    darwin::os_preadv(fd, bufs, offset)
}

#[inline]
pub fn pwritev(fd: Fd, bufs: &[&[u8]], offset: u64) -> Result<usize, OsError> {
    darwin::os_pwritev(fd, bufs, offset)
}

#[inline]
pub fn fallocate(fd: Fd, mode: FallocateMode, offset: u64, len: u64) -> Result<(), OsError> {
    darwin::os_fallocate(fd, mode, offset, len)
}

#[inline]
pub fn set_cloexec(fd: Fd) -> Result<(), OsError> {
    darwin::os_set_cloexec(fd)
}

#[inline]
pub fn kqueue() -> Result<Fd, OsError> {
    darwin::kqueue_create()
}

#[inline]
pub fn kevent64(
    kq: Fd,
    changes: &[Kevent64],
    events: &mut [Kevent64],
    immediate: bool,
    timeout_ns: Option<u64>,
) -> Result<usize, OsError> {
    darwin::kevent64_call(kq, changes, events, immediate, timeout_ns)
}

#[inline]
pub fn net_accept(fd: Fd) -> Result<(Fd, Option<OsSockAddr>), OsError> {
    darwin::net_accept(fd)
}

#[inline]
pub fn net_connect(fd: Fd, addr: OsSockAddr) -> Result<bool, OsError> {
    darwin::net_connect(fd, addr)
}

#[inline]
pub fn net_take_so_error(fd: Fd) -> Result<(), OsError> {
    darwin::net_take_so_error(fd)
}

#[inline]
pub fn net_recv(fd: Fd, buf: &mut [u8], flags: u32) -> Result<usize, OsError> {
    darwin::net_recv(fd, buf, flags)
}

#[inline]
pub fn net_send(fd: Fd, buf: &[u8], flags: u32) -> Result<usize, OsError> {
    darwin::net_send(fd, buf, flags)
}

#[inline]
pub fn net_recvfrom(
    fd: Fd,
    buf: &mut [u8],
    flags: u32,
) -> Result<(usize, Option<OsSockAddr>), OsError> {
    darwin::net_recvfrom(fd, buf, flags)
}

#[inline]
pub fn net_sendto(fd: Fd, buf: &[u8], addr: OsSockAddr, flags: u32) -> Result<usize, OsError> {
    darwin::net_sendto(fd, buf, addr, flags)
}

#[inline]
pub fn net_shutdown(fd: Fd, how: u8) -> Result<(), OsError> {
    darwin::net_shutdown(fd, how)
}

/// Returns the number of currently open file descriptors in this process (`proc_pidinfo(PROC_PIDLISTFDS)`).
#[cfg(not(target_os = "ios"))]
#[inline]
pub fn open_fd_count() -> Result<usize, OsError> {
    darwin::open_fd_count()
}

/// Spawns a child process via `posix_spawn` with `POSIX_SPAWN_CLOEXEC_DEFAULT`, explicit stdio
/// actions, optional `addfchdir_np`, and reset signal dispositions.
#[cfg(not(target_os = "ios"))]
#[inline]
pub fn posix_spawn_child(spec: &DarwinSpawnSpec<'_>) -> Result<u32, OsError> {
    darwin::posix_spawn_child(spec)
}

/// Reaps child `pid` via `waitpid`, returning `Ok(None)` when `nohang` is set and still running.
#[cfg(not(target_os = "ios"))]
#[inline]
pub fn waitpid_child(
    pid: u32,
    nohang: bool,
) -> Result<Option<crate::process::ChildExitStatus>, OsError> {
    darwin::waitpid_child(pid, nohang)
}

#[cfg(not(target_os = "ios"))]
#[must_use]
#[inline]
pub const fn signal_to_darwin_signo(signal: crate::signal::Signal) -> i32 {
    darwin::signal_to_darwin_signo(signal)
}

#[cfg(not(target_os = "ios"))]
#[must_use]
#[inline]
pub const fn signal_from_darwin_signo(signo: i32) -> Option<crate::signal::Signal> {
    darwin::signal_from_darwin_signo(signo)
}

/// Refcounted `SIG_IGN` acquisition preserving the full prior `struct sigaction` (`sa_handler`,
/// `sa_mask`, `sa_flags`) across concurrent `SignalCap` watchers.
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[inline]
pub fn acquire_signal_ignore(signal: crate::signal::Signal) -> Result<(), OsError> {
    darwin::acquire_signal_ignore(signal)
}

/// Releases one `SIG_IGN` watcher reference, restoring the exact original `struct sigaction` when
/// the last watcher for `signal` closes.
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[inline]
pub fn release_signal_ignore(signal: crate::signal::Signal) -> Result<(), OsError> {
    darwin::release_signal_ignore(signal)
}

/// Sets process disposition of `signal` to `SIG_IGN` (used by `EVFILT_SIGNAL`), returning the
/// previous handler value for restoration.
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[inline]
pub fn set_signal_ignore(signal: crate::signal::Signal) -> Result<usize, OsError> {
    darwin::set_signal_ignore(signal)
}

/// Restores a previously captured signal handler disposition for `signal`.
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[inline]
pub fn restore_signal_handler(
    signal: crate::signal::Signal,
    prev_handler: usize,
) -> Result<(), OsError> {
    darwin::restore_signal_handler(signal, prev_handler)
}

/// Verifies a DER certificate chain against Apple's system trust store (`SecTrustEvaluateWithError`).
#[inline]
pub fn verify_system_tls_chain(
    chain_ders: &[&[u8]],
    server_name: &str,
    now_unix_secs: i64,
) -> Result<(), SystemTrustError> {
    darwin::verify_system_tls_chain(chain_ders, server_name, now_unix_secs)
}

/// Encodes a system TLS trust verification request into `dst` for worker-pool offloading.
#[must_use]
#[inline]
pub fn encode_system_trust_request(
    chain_ders: &[&[u8]],
    server_name: &str,
    now_unix_secs: i64,
    dst: &mut [u8],
) -> Option<usize> {
    darwin::encode_system_trust_request(chain_ders, server_name, now_unix_secs, dst)
}

/// Worker-pool evaluator decoding a request from [`encode_system_trust_request`] and calling
/// `SecTrustEvaluateWithError`. Returns `0` on success or a non-zero [`SystemTrustError`] code.
#[must_use]
#[inline]
pub fn eval_system_tls_chain_buf(payload: &[u8]) -> u32 {
    darwin::eval_system_tls_chain_buf(payload)
}

/// Verifies that the host XNU kernel enforces `O_RESOLVE_BENEATH` (macOS 15.4+ / iOS 18.4+)
/// by attempting `openat(dir, "..", O_RDONLY | O_RESOLVE_BENEATH)` and requiring
/// [`crate::error::ErrorKind::NotCapable`].
#[inline]
pub fn verify_beneath_confinement() -> Result<(), OsError> {
    darwin::verify_beneath_confinement()
}

/// Internal ABI table consumed by `scripts/verify_darwin_abi.py`.
#[doc(hidden)]
#[must_use]
#[inline]
pub const fn __abi_probe_entries() -> &'static [(&'static str, i64)] {
    darwin::abi_probe_entries()
}
