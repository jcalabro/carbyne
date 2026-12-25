//! Apple Darwin backend over public `libSystem.B.dylib` APIs (macOS 15.4+ / iOS 18.4+).

mod ffi;
mod security_ffi;

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use crate::args::StartInfo;
use crate::cpu::CpuFeatures;
use crate::error::{ErrorKind, OsError};
use crate::os::darwin::QosClass;
use crate::os::fs::{
    FallocateMode, FileKind, FileStat, LeafName, OpenFlags, RenameFlags, ResolveMode, UnlinkFlags,
};

pub use ffi::Kevent64;
pub use security_ffi::SystemTrustError;
pub(crate) use security_ffi::{
    encode_system_trust_request, eval_system_tls_chain_buf, verify_system_tls_chain,
};
pub(crate) const EVFILT_READ: i16 = ffi::EVFILT_READ;
pub(crate) const EVFILT_WRITE: i16 = ffi::EVFILT_WRITE;
pub(crate) const EVFILT_PROC: i16 = ffi::EVFILT_PROC;
pub(crate) const EVFILT_SIGNAL: i16 = ffi::EVFILT_SIGNAL;
pub(crate) const EVFILT_TIMER: i16 = ffi::EVFILT_TIMER;
pub(crate) const EVFILT_USER: i16 = ffi::EVFILT_USER;
pub(crate) const EV_ADD: u16 = ffi::EV_ADD;
pub(crate) const EV_DELETE: u16 = ffi::EV_DELETE;
pub(crate) const EV_ENABLE: u16 = ffi::EV_ENABLE;
pub(crate) const EV_DISABLE: u16 = ffi::EV_DISABLE;
pub(crate) const EV_ONESHOT: u16 = ffi::EV_ONESHOT;
pub(crate) const EV_CLEAR: u16 = ffi::EV_CLEAR;
pub(crate) const EV_DISPATCH: u16 = ffi::EV_DISPATCH;
pub(crate) const EV_ERROR: u16 = ffi::EV_ERROR;
pub(crate) const EV_EOF: u16 = ffi::EV_EOF;
pub(crate) const NOTE_TRIGGER: u32 = ffi::NOTE_TRIGGER;
pub(crate) const NOTE_NSECONDS: u32 = ffi::NOTE_NSECONDS;
pub(crate) const NOTE_CRITICAL: u32 = ffi::NOTE_CRITICAL;
pub(crate) const NOTE_LEEWAY: u32 = ffi::NOTE_LEEWAY;
pub(crate) const NOTE_EXIT: u32 = ffi::NOTE_EXIT;
pub(crate) const NOTE_EXITSTATUS: u32 = ffi::NOTE_EXITSTATUS;
use crate::os::mem::{MemAdvice, MemProt};
use crate::os::net::{OsSockAddr, SocketDomain, SocketFlags, SocketProtocol, SocketType};
use crate::os::thread::ThreadStart;
use crate::os::time::ClockId;
#[cfg(not(target_os = "ios"))]
use crate::process::{CStrPtr, ChildExitStatus};
#[cfg(not(target_os = "ios"))]
use crate::signal::{Signal, SignalSet};
use crate::sys::{Fd, PageFaults};
use crate::topology::{CoreInfo, MAX_SHARDS, SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap};

static CACHED_PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

#[inline]
#[allow(unsafe_code)]
fn last_raw_errno() -> c_int {
    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` in `libSystem`.
    let ptr = unsafe { ffi::__error() };
    if ptr.is_null() {
        return 5; // EIO
    }

    // SAFETY: `ptr` is non-null and points to the calling thread's initialized `c_int` errno.
    unsafe { *ptr }
}

#[inline]
fn last_os_error() -> OsError {
    OsError::from_darwin(last_raw_errno())
}

#[allow(unsafe_code)]
pub(crate) fn os_page_size() -> usize {
    let cached = CACHED_PAGE_SIZE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }

    // SAFETY: `getpagesize` takes no arguments and always returns a positive page size.
    let raw = unsafe { ffi::getpagesize() };
    let pg = usize::try_from(raw)
        .ok()
        .filter(|&sz| sz >= 4096 && sz.is_power_of_two())
        .unwrap_or(16_384);
    CACHED_PAGE_SIZE.store(pg, Ordering::Relaxed);
    pg
}

#[cfg(all(
    not(test),
    not(miri),
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn __carbyne_main(args: crate::ProcessArgs) -> i32;
}

/// Anchor referenced by `carbyne_sys::entry!` so `ld64` pulls this CGU (including C `main`) out
/// of `libcarbyne_sys.rlib` even under `-Wl,-dead_strip`.
///
/// # Safety
///
/// Internal linker anchor only; must never be called directly.
#[cfg(all(
    not(test),
    not(miri),
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[allow(unsafe_code)]
pub unsafe extern "C" fn __carbyne_start() -> ! {
    let _ = core::hint::black_box(main as *const () as usize);
    os_exit(101)
}

#[cfg(all(
    not(test),
    not(miri),
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn main(
    arg_count: c_int,
    argv: *const *const u8,
    envp: *const *const u8,
    apple: *const *const u8,
) -> c_int {
    use core::cell::UnsafeCell;
    use core::sync::atomic::AtomicBool;

    struct SyncRandom(UnsafeCell<[u8; 16]>);
    // SAFETY: Written once at startup prior to creating shared `&'static [u8; 16]` borrows.
    unsafe impl Sync for SyncRandom {}

    static RANDOM_INIT: AtomicBool = AtomicBool::new(false);
    static STARTUP_RANDOM: SyncRandom = SyncRandom(UnsafeCell::new([0u8; 16]));

    let page_size = os_page_size();

    let random_ref = if RANDOM_INIT.swap(true, Ordering::SeqCst) {
        None
    } else {
        let mut buf = [0u8; 16];
        if entropy_fill(&mut buf).is_ok() {
            let dst = STARTUP_RANDOM.0.get();
            // SAFETY: Guarded by `RANDOM_INIT` so this write executes at most once before any borrow.
            unsafe {
                core::ptr::write(dst, buf);
            }

            // SAFETY: `STARTUP_RANDOM` is immutable for the rest of the process lifetime.
            Some(unsafe { &*dst })
        } else {
            None
        }
    };

    // SAFETY: `dyld` guarantees `argv`, `envp`, and `apple` strings remain immutable for `'static`.
    let proc_args = unsafe {
        crate::ProcessArgs::from_darwin_main(arg_count, argv, envp, apple, page_size, random_ref)
    };

    crate::cpu::init_from_auxv(0, 0);
    if verify_beneath_confinement().is_err() {
        let _ = crate::write_stderr_all(
            b"carbyne: host XNU kernel does not enforce O_RESOLVE_BENEATH (requires macOS 15.4+ / iOS 18.4+)\n",
        );
        os_exit(101);
    }
    crate::os::embed::mark_attached_from_entry();

    // SAFETY: `__carbyne_main` is defined by `carbyne_sys::entry!` with `extern "Rust"` ABI.
    let code = unsafe { __carbyne_main(proc_args) };
    os_exit(code)
}

pub(crate) fn embed_attach() -> Result<(), OsError> {
    let _ = os_page_size();
    crate::cpu::init_from_auxv(0, 0);
    verify_beneath_confinement()
}

#[allow(unsafe_code, clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
pub(crate) fn mem_budget() -> Option<usize> {
    #[cfg(target_os = "ios")]
    {
        // SAFETY: `os_proc_available_memory` is a public iOS `libSystem` query taking no args.
        Some(unsafe { ffi::os_proc_available_memory() })
    }
    #[cfg(not(target_os = "ios"))]
    {
        None
    }
}

/// XNU 15.4–15.8 (Sequoia) reports `O_RESOLVE_BENEATH` escapes as `EACCES` (13), whereas
/// XNU 26+ (Tahoe) reports `ENOTCAPABLE` (107). Set by `verify_beneath_confinement()`.
static BENEATH_ESCAPE_USES_EACCES: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Verifies the host XNU kernel enforces `O_RESOLVE_BENEATH` (macOS 15.4+ / iOS 18.4+) rather
/// than silently ignoring unknown open flags on older kernels.
#[allow(unsafe_code)]
pub(crate) fn verify_beneath_confinement() -> Result<(), OsError> {
    // Prefer the sandbox-accessible user temp directory (`confstr(_CS_DARWIN_USER_TEMP_DIR)`)
    // so the check succeeds inside iOS app containers where `/tmp` and `/` are denied.
    let mut dir_fd: c_int = -1;
    let mut tmp_buf = [0u8; 512];
    if let Ok(n) = temp_dir(&mut tmp_buf)
        && n > 0
        && n < tmp_buf.len()
        && let Ok(c_tmp) = CStr::from_bytes_until_nul(tmp_buf.get(..=n).unwrap_or(&[0]))
    {
        // SAFETY: Variadic `openat` without `O_CREAT` takes no mode argument.
        dir_fd = unsafe {
            ffi::openat(
                ffi::AT_FDCWD,
                c_tmp.as_ptr(),
                ffi::O_RDONLY | ffi::O_DIRECTORY | ffi::O_CLOEXEC,
            )
        };
    }

    if dir_fd < 0 {
        // Fallback to `.` (verifying it is not `/`), then `/usr` or `/tmp`.
        // SAFETY: Variadic `openat` without `O_CREAT` takes no mode argument.
        dir_fd = unsafe {
            ffi::openat(
                ffi::AT_FDCWD,
                c".".as_ptr(),
                ffi::O_RDONLY | ffi::O_DIRECTORY | ffi::O_CLOEXEC,
            )
        };
    }
    if dir_fd >= 0 {
        let mut st_dot = zero_stat();
        let mut st_parent = zero_stat();
        // SAFETY: `st_dot` is a valid writable Darwin `struct stat`.
        let dot_ok = unsafe { ffi::fstat(dir_fd, &raw mut st_dot) == 0 };
        // SAFETY: `st_parent` is a valid writable Darwin `struct stat`.
        let parent_ok = unsafe {
            ffi::fstatat(
                dir_fd,
                c"..".as_ptr(),
                &raw mut st_parent,
                ffi::AT_SYMLINK_NOFOLLOW,
            ) == 0
        };
        let is_root = dot_ok
            && parent_ok
            && st_dot.st_dev == st_parent.st_dev
            && st_dot.st_ino == st_parent.st_ino;
        if is_root {
            // SAFETY: Closing root directory descriptor before opening a non-root fallback.
            let _ = unsafe { ffi::close(dir_fd) };
            dir_fd = -1;
        }
    }

    if dir_fd < 0 {
        for fallback in [c"/usr", c"/tmp"] {
            // SAFETY: Variadic `openat` without `O_CREAT` takes no mode argument.
            dir_fd = unsafe {
                ffi::openat(
                    ffi::AT_FDCWD,
                    fallback.as_ptr(),
                    ffi::O_RDONLY | ffi::O_DIRECTORY | ffi::O_CLOEXEC,
                )
            };
            if dir_fd >= 0 {
                break;
            }
        }
    }

    if dir_fd < 0 {
        return Err(last_os_error());
    }

    // SAFETY: Variadic `openat` testing kernel enforcement of `O_RESOLVE_BENEATH` against `".."`.
    let escape_fd = unsafe {
        ffi::openat(
            dir_fd,
            c"..".as_ptr(),
            ffi::O_RDONLY | ffi::O_DIRECTORY | ffi::O_CLOEXEC | ffi::O_RESOLVE_BENEATH,
        )
    };
    let escape_err = if escape_fd < 0 {
        Some(last_os_error())
    } else {
        // SAFETY: Closing freshly opened descriptor.
        let _ = unsafe { ffi::close(escape_fd) };
        None
    };

    let result = match escape_err {
        Some(err) if err.kind() == ErrorKind::NotCapable => {
            BENEATH_ESCAPE_USES_EACCES.store(false, Ordering::Release);
            Ok(())
        }
        Some(err) if err.kind() == ErrorKind::PermissionDenied => {
            // XNU 15.4–15.8 (Sequoia) returns `EACCES` on `O_RESOLVE_BENEATH` escapes; prove that
            // plain `openat(dir_fd, "..")` succeeds so pre-15.4 permission failures cannot pass.
            // SAFETY: Variadic `openat` without `O_CREAT` takes no mode argument.
            let plain_fd = unsafe {
                ffi::openat(
                    dir_fd,
                    c"..".as_ptr(),
                    ffi::O_RDONLY | ffi::O_DIRECTORY | ffi::O_CLOEXEC,
                )
            };
            if plain_fd >= 0 {
                // SAFETY: Closing freshly opened probe descriptor.
                let _ = unsafe { ffi::close(plain_fd) };
                BENEATH_ESCAPE_USES_EACCES.store(true, Ordering::Release);
                Ok(())
            } else {
                Err(OsError::from_carbyne(ErrorKind::Unsupported))
            }
        }
        _ => Err(OsError::from_carbyne(ErrorKind::Unsupported)),
    };

    // SAFETY: Closing freshly opened directory descriptor.
    let _ = unsafe { ffi::close(dir_fd) };
    result
}

/// On XNU 15.4–15.8 (where `O_RESOLVE_BENEATH` returns `EACCES`), distinguishes confinement
/// escapes (absolute paths, `..`, or symlink components) from genuine `chmod 000` permissions.
#[allow(unsafe_code)]
fn is_sequoia_beneath_escape(dir_fd: c_int, path: &CStr) -> bool {
    let bytes = path.to_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.first() == Some(&b'/') {
        return true;
    }
    if bytes.split(|&b| b == b'/').any(|comp| comp == b"..") {
        return true;
    }

    let mut scratch = [0u8; 1024];
    if bytes.len() >= scratch.len() {
        return true;
    }

    let mut pos = 0usize;
    while pos < bytes.len() {
        while bytes.get(pos) == Some(&b'/') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        while pos < bytes.len() && bytes.get(pos) != Some(&b'/') {
            pos += 1;
        }
        let Some(dst) = scratch.get_mut(..pos) else {
            return true;
        };
        let Some(src) = bytes.get(..pos) else {
            return true;
        };
        dst.copy_from_slice(src);
        if let Some(nul) = scratch.get_mut(pos) {
            *nul = 0;
        } else {
            return true;
        }
        let mut st = zero_stat();
        // SAFETY: `scratch[..=pos]` is NUL-terminated and `st` is a valid writable `struct stat`.
        let rc = unsafe {
            ffi::fstatat(
                dir_fd,
                scratch.as_ptr().cast(),
                &raw mut st,
                ffi::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return false;
        }
        if (st.st_mode & 0o170_000) == 0o120_000 {
            return true;
        }
    }

    false
}

#[allow(unsafe_code)]
pub(crate) fn os_close(fd: Fd) -> Result<(), OsError> {
    if fd.raw_inner() < 0 {
        return Err(OsError::bad_handle());
    }

    // SAFETY: Closing a file descriptor cannot violate Rust memory safety.
    let ret = unsafe { ffi::close(fd.raw_inner()) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_read(fd: Fd, buf: &mut [u8]) -> Result<usize, OsError> {
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    let ret = unsafe { ffi::read(fd.raw_inner(), buf.as_mut_ptr().cast(), buf.len()) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn os_write(fd: Fd, buf: &[u8]) -> Result<usize, OsError> {
    // SAFETY: `buf` is valid for reads of `buf.len()` bytes.
    let ret = unsafe { ffi::write(fd.raw_inner(), buf.as_ptr().cast(), buf.len()) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

pub(crate) fn os_write_all(fd: Fd, mut buf: &[u8]) -> Result<(), OsError> {
    while !buf.is_empty() {
        match os_write(fd, buf) {
            Ok(0) => return Err(OsError::broken_pipe()),
            Ok(n) => {
                buf = buf.get(n..).ok_or_else(OsError::invalid_input)?;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_ftruncate(fd: Fd, len: u64) -> Result<(), OsError> {
    let len_i64 = i64::try_from(len).map_err(|_| OsError::invalid_input())?;
    // SAFETY: Truncating an open file descriptor cannot violate Rust memory safety.
    let ret = unsafe { ffi::ftruncate(fd.raw_inner(), len_i64) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_open_dev_null() -> Result<Fd, OsError> {
    // SAFETY: Variadic `openat` with no `O_CREAT` takes no mode argument.
    let raw = unsafe {
        ffi::openat(
            ffi::AT_FDCWD,
            c"/dev/null".as_ptr(),
            ffi::O_RDWR | ffi::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(last_os_error());
    }

    Ok(Fd::from_raw_inner(raw))
}

#[allow(unsafe_code)]
fn set_fd_cloexec(raw: c_int) -> Result<(), OsError> {
    // SAFETY: Variadic `fcntl(fd, F_SETFD, FD_CLOEXEC)` sets close-on-exec flag.
    let ret = unsafe { ffi::fcntl(raw, ffi::F_SETFD, ffi::FD_CLOEXEC) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
fn set_fd_nonblock(raw: c_int) -> Result<(), OsError> {
    // SAFETY: Variadic `fcntl(fd, F_GETFL)` reads file status flags.
    let flags = unsafe { ffi::fcntl(raw, ffi::F_GETFL) };
    if flags < 0 {
        return Err(last_os_error());
    }

    // SAFETY: Variadic `fcntl(fd, F_SETFL, flags | O_NONBLOCK)` enables non-blocking mode.
    let ret = unsafe { ffi::fcntl(raw, ffi::F_SETFL, flags | ffi::O_NONBLOCK) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
fn set_fd_nosigpipe(raw: c_int) -> Result<(), OsError> {
    let one: c_int = 1;
    // SAFETY: Variadic `fcntl(fd, F_SETNOSIGPIPE, 1)` suppresses `SIGPIPE` per pipe fd without
    // mutating process-wide signal dispositions.
    let ret = unsafe { ffi::fcntl(raw, ffi::F_SETNOSIGPIPE, one) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_pipe_cloexec() -> Result<(Fd, Fd), OsError> {
    let mut fds: [c_int; 2] = [-1, -1];
    // SAFETY: `fds` points to 2 writable `c_int` slots.
    let ret = unsafe { ffi::pipe(fds.as_mut_ptr()) };
    if ret != 0 {
        return Err(last_os_error());
    }

    let [read_raw, write_raw] = fds;
    if let Err(err) = set_fd_cloexec(read_raw)
        .and_then(|()| set_fd_cloexec(write_raw))
        .and_then(|()| set_fd_nosigpipe(read_raw))
        .and_then(|()| set_fd_nosigpipe(write_raw))
    {
        // SAFETY: Closing freshly created pipe ends on setup error.
        let _ = unsafe { ffi::close(read_raw) };
        // SAFETY: Closing freshly created pipe ends on setup error.
        let _ = unsafe { ffi::close(write_raw) };
        return Err(err);
    }

    Ok((Fd::from_raw_inner(read_raw), Fd::from_raw_inner(write_raw)))
}

#[allow(unsafe_code)]
pub(crate) fn os_pipe_nonblock() -> Result<(Fd, Fd), OsError> {
    let (r, w) = os_pipe_cloexec()?;
    if let Err(err) = set_fd_nonblock(r.raw_inner()).and_then(|()| set_fd_nonblock(w.raw_inner())) {
        let _ = os_close(r);
        let _ = os_close(w);
        return Err(err);
    }

    Ok((r, w))
}

#[allow(unsafe_code)]
pub(crate) fn os_open_at(
    dir: Option<Fd>,
    path: &CStr,
    flags: OpenFlags,
    resolve: ResolveMode,
    mode: u32,
) -> Result<Fd, OsError> {
    let dir_fd = dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    let mut oflag: c_int = match (
        flags.contains(OpenFlags::READ),
        flags.contains(OpenFlags::WRITE),
    ) {
        (true, true) => ffi::O_RDWR,
        (false, true) => ffi::O_WRONLY,
        _ => ffi::O_RDONLY,
    };

    if flags.contains(OpenFlags::CREATE) {
        oflag |= ffi::O_CREAT;
    }

    if flags.contains(OpenFlags::EXCLUSIVE) {
        oflag |= ffi::O_EXCL;
    }

    if flags.contains(OpenFlags::TRUNCATE) {
        oflag |= ffi::O_TRUNC;
    }

    if flags.contains(OpenFlags::APPEND) {
        oflag |= ffi::O_APPEND;
    }

    if flags.contains(OpenFlags::NONBLOCK) {
        oflag |= ffi::O_NONBLOCK;
    }

    if flags.contains(OpenFlags::DIRECTORY) {
        oflag |= ffi::O_DIRECTORY;
    }

    if flags.contains(OpenFlags::NOFOLLOW) {
        oflag |= ffi::O_NOFOLLOW;
    }

    if flags.contains(OpenFlags::CLOEXEC) {
        oflag |= ffi::O_CLOEXEC;
    }

    let needs_beneath = resolve.contains(ResolveMode::BENEATH)
        || (resolve.contains(ResolveMode::NO_SYMLINKS) && dir.is_some());
    if cfg!(feature = "hosted") && needs_beneath && !crate::os::embed::is_attached() {
        return Err(OsError::from_carbyne(ErrorKind::NotCapable));
    }

    if resolve.contains(ResolveMode::BENEATH) {
        oflag |= ffi::O_RESOLVE_BENEATH;
    }

    if resolve.contains(ResolveMode::NO_SYMLINKS) {
        oflag |= ffi::O_NOFOLLOW_ANY;
        if dir.is_some() {
            oflag |= ffi::O_RESOLVE_BENEATH;
        }
    }

    let raw = if flags.contains(OpenFlags::CREATE) {
        let mode_arg: c_uint = mode;
        // SAFETY: `openat` is declared variadic (`...`); pass `c_uint` (promoted `mode_t`) when `O_CREAT` is set.
        unsafe { ffi::openat(dir_fd, path.as_ptr(), oflag, mode_arg) }
    } else {
        // SAFETY: `openat` without `O_CREAT` takes no mode argument.
        unsafe { ffi::openat(dir_fd, path.as_ptr(), oflag) }
    };

    if raw < 0 {
        let code = last_raw_errno();
        if (oflag & ffi::O_RESOLVE_BENEATH) != 0
            && code == 13
            && BENEATH_ESCAPE_USES_EACCES.load(Ordering::Acquire)
            && is_sequoia_beneath_escape(dir_fd, path)
        {
            return Err(OsError::from_darwin_with_kind(code, ErrorKind::NotCapable));
        }
        return Err(OsError::from_darwin(code));
    }

    if flags.contains(OpenFlags::DIRECT) {
        let one: c_int = 1;
        // SAFETY: Variadic `fcntl(fd, F_NOCACHE, 1)` enables cache-bypass direct I/O on Darwin.
        let rc = unsafe { ffi::fcntl(raw, ffi::F_NOCACHE, one) };
        if rc != 0 {
            let err = last_os_error();
            // SAFETY: Closing freshly opened descriptor on `F_NOCACHE` failure.
            let _ = unsafe { ffi::close(raw) };
            return Err(err);
        }
    }

    Ok(Fd::from_raw_inner(raw))
}

#[allow(unsafe_code)]
pub(crate) fn os_mkdir_at(dir: Option<Fd>, name: LeafName<'_>, mode: u32) -> Result<(), OsError> {
    let dir_fd = dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    let mode_u16 = u16::try_from(mode & 0o7777).unwrap_or(0o755);
    // SAFETY: `name.as_cstr()` is a validated NUL-terminated single leaf component.
    let ret = unsafe { ffi::mkdirat(dir_fd, name.as_cstr().as_ptr(), mode_u16) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_unlink_at(
    dir: Option<Fd>,
    name: LeafName<'_>,
    flags: UnlinkFlags,
) -> Result<(), OsError> {
    let dir_fd = dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    let flag = if flags.contains(UnlinkFlags::REMOVE_DIR) {
        ffi::AT_REMOVEDIR
    } else {
        0
    };
    // SAFETY: `name.as_cstr()` is a validated NUL-terminated single leaf component.
    let ret = unsafe { ffi::unlinkat(dir_fd, name.as_cstr().as_ptr(), flag) };
    if ret != 0 {
        let raw_err = last_raw_errno();
        // BSD/Darwin returns `EPERM` when unlinking a directory without `AT_REMOVEDIR`;
        // normalize to `ErrorKind::IsADirectory` to match the portable contract (Linux `EISDIR`).
        if raw_err == ffi::EPERM
            && !flags.contains(UnlinkFlags::REMOVE_DIR)
            && os_stat_at(dir, name).is_ok_and(FileStat::is_dir)
        {
            return Err(OsError::from_darwin_with_kind(
                raw_err,
                ErrorKind::IsADirectory,
            ));
        }

        return Err(OsError::from_darwin(raw_err));
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_rename_at(
    old_dir: Option<Fd>,
    old_name: LeafName<'_>,
    new_dir: Option<Fd>,
    new_name: LeafName<'_>,
    flags: RenameFlags,
) -> Result<(), OsError> {
    let from_fd = old_dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    let to_fd = new_dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    let mut darwin_flags: c_uint = 0;
    if flags.contains(RenameFlags::NO_REPLACE) {
        darwin_flags |= ffi::RENAME_EXCL;
    }

    if flags.contains(RenameFlags::EXCHANGE) {
        darwin_flags |= ffi::RENAME_SWAP;
    }

    // SAFETY: Both names are validated NUL-terminated single leaf components.
    let ret = unsafe {
        ffi::renameatx_np(
            from_fd,
            old_name.as_cstr().as_ptr(),
            to_fd,
            new_name.as_cstr().as_ptr(),
            darwin_flags,
        )
    };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_symlink_at(
    target: &CStr,
    new_dir: Option<Fd>,
    link: LeafName<'_>,
) -> Result<(), OsError> {
    let dir_fd = new_dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    // SAFETY: `target` and `link` are valid NUL-terminated C strings.
    let ret = unsafe { ffi::symlinkat(target.as_ptr(), dir_fd, link.as_cstr().as_ptr()) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

fn stat_to_file_stat(st: &ffi::Stat) -> FileStat {
    let mode = u32::from(st.st_mode);
    FileStat {
        size: u64::try_from(st.st_size).unwrap_or(0),
        blocks: u64::try_from(st.st_blocks).unwrap_or(0),
        blksize: u32::try_from(st.st_blksize).unwrap_or(0),
        mode,
        nlink: u32::from(st.st_nlink),
        uid: st.st_uid,
        gid: st.st_gid,
        ino: st.st_ino,
        dev: u64::try_from(st.st_dev).unwrap_or(0),
        kind: FileKind::from_posix_mode(mode),
        mtime_sec: st.st_mtimespec.tv_sec,
        mtime_nsec: u32::try_from(st.st_mtimespec.tv_nsec).unwrap_or(0),
        atime_sec: st.st_atimespec.tv_sec,
        atime_nsec: u32::try_from(st.st_atimespec.tv_nsec).unwrap_or(0),
        ctime_sec: st.st_ctimespec.tv_sec,
        ctime_nsec: u32::try_from(st.st_ctimespec.tv_nsec).unwrap_or(0),
    }
}

const fn zero_stat() -> ffi::Stat {
    let zero_ts = ffi::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    ffi::Stat {
        st_dev: 0,
        st_mode: 0,
        st_nlink: 0,
        st_ino: 0,
        st_uid: 0,
        st_gid: 0,
        st_rdev: 0,
        _pad0: 0,
        st_atimespec: zero_ts,
        st_mtimespec: zero_ts,
        st_ctimespec: zero_ts,
        st_birthtimespec: zero_ts,
        st_size: 0,
        st_blocks: 0,
        st_blksize: 0,
        st_flags: 0,
        st_gen: 0,
        st_lspare: 0,
        st_qspare: [0; 2],
    }
}

#[allow(unsafe_code)]
pub(crate) fn os_stat_at(dir: Option<Fd>, name: LeafName<'_>) -> Result<FileStat, OsError> {
    let dir_fd = dir.map_or(ffi::AT_FDCWD, Fd::raw_inner);
    let mut st = zero_stat();
    // SAFETY: `AT_SYMLINK_NOFOLLOW` is always passed so leaf symlinks cannot escape `dir`.
    let ret = unsafe {
        ffi::fstatat(
            dir_fd,
            name.as_cstr().as_ptr(),
            &raw mut st,
            ffi::AT_SYMLINK_NOFOLLOW,
        )
    };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(stat_to_file_stat(&st))
}

#[allow(unsafe_code)]
pub(crate) fn os_fstat(fd: Fd) -> Result<FileStat, OsError> {
    let mut st = zero_stat();
    // SAFETY: `st` is a valid writable Darwin arm64 `struct stat`.
    let ret = unsafe { ffi::fstat(fd.raw_inner(), &raw mut st) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(stat_to_file_stat(&st))
}

#[allow(unsafe_code)]
pub(crate) fn barrier_fsync(fd: Fd) -> Result<(), OsError> {
    // SAFETY: Variadic `fcntl(fd, F_BARRIERFSYNC)` takes no additional arguments.
    let ret = unsafe { ffi::fcntl(fd.raw_inner(), ffi::F_BARRIERFSYNC) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn full_fsync(fd: Fd) -> Result<(), OsError> {
    // SAFETY: Variadic `fcntl(fd, F_FULLFSYNC)` flushes file/directory data and metadata to media.
    let ret = unsafe { ffi::fcntl(fd.raw_inner(), ffi::F_FULLFSYNC) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_pread(fd: Fd, buf: &mut [u8], offset: u64) -> Result<usize, OsError> {
    let off = i64::try_from(offset).map_err(|_| OsError::invalid_input())?;
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    let ret = unsafe { ffi::pread(fd.raw_inner(), buf.as_mut_ptr().cast(), buf.len(), off) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn os_pwrite(fd: Fd, buf: &[u8], offset: u64) -> Result<usize, OsError> {
    let off = i64::try_from(offset).map_err(|_| OsError::invalid_input())?;
    // SAFETY: `buf` is valid for reads of `buf.len()` bytes.
    let ret = unsafe { ffi::pwrite(fd.raw_inner(), buf.as_ptr().cast(), buf.len(), off) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn os_preadv(fd: Fd, bufs: &mut [&mut [u8]], offset: u64) -> Result<usize, OsError> {
    const MAX_IOV: usize = 16;
    let off = i64::try_from(offset).map_err(|_| OsError::invalid_input())?;
    let count = bufs.len().min(MAX_IOV);
    let mut iovs = [ffi::Iovec {
        iov_base: core::ptr::null_mut(),
        iov_len: 0,
    }; MAX_IOV];
    for (dst, src) in iovs.iter_mut().zip(bufs.iter_mut()).take(count) {
        dst.iov_base = src.as_mut_ptr().cast();
        dst.iov_len = src.len();
    }

    let cnt = c_int::try_from(count).map_err(|_| OsError::invalid_input())?;
    // SAFETY: Every `iov` entry points to a valid mutable slice in `bufs` for the duration of the call.
    let ret = unsafe { ffi::preadv(fd.raw_inner(), iovs.as_ptr(), cnt, off) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn os_pwritev(fd: Fd, bufs: &[&[u8]], offset: u64) -> Result<usize, OsError> {
    const MAX_IOV: usize = 16;
    let off = i64::try_from(offset).map_err(|_| OsError::invalid_input())?;
    let count = bufs.len().min(MAX_IOV);
    let mut iovs = [ffi::Iovec {
        iov_base: core::ptr::null_mut(),
        iov_len: 0,
    }; MAX_IOV];
    for (dst, src) in iovs.iter_mut().zip(bufs.iter()).take(count) {
        dst.iov_base = src.as_ptr().cast_mut().cast();
        dst.iov_len = src.len();
    }

    let cnt = c_int::try_from(count).map_err(|_| OsError::invalid_input())?;
    // SAFETY: Every `iov` entry points to a valid immutable slice in `bufs`; `pwritev` only reads.
    let ret = unsafe { ffi::pwritev(fd.raw_inner(), iovs.as_ptr(), cnt, off) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

fn zero_file_range(fd: Fd, mut start: u64, end: u64) -> Result<(), OsError> {
    const ZERO_CHUNK: [u8; 4096] = [0u8; 4096];
    while start < end {
        let want =
            usize::try_from((end - start).min(ZERO_CHUNK.len() as u64)).unwrap_or(ZERO_CHUNK.len());
        let Some(slice) = ZERO_CHUNK.get(..want) else {
            return Err(OsError::invalid_input());
        };

        let n = match os_pwrite(fd, slice, start) {
            Ok(0) => return Err(OsError::from_carbyne(ErrorKind::Io)),
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        start = start.saturating_add(n as u64);
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn os_fallocate(
    fd: Fd,
    mode: FallocateMode,
    offset: u64,
    len: u64,
) -> Result<(), OsError> {
    // APFS `F_PUNCHHOLE` operates on 4 KiB filesystem block boundaries (E31).
    const APFS_BLK: u64 = 4096;

    if len == 0 {
        return Err(OsError::invalid_input());
    }

    let end = offset.checked_add(len).ok_or_else(OsError::invalid_input)?;
    let _ = i64::try_from(end).map_err(|_| OsError::invalid_input())?;

    let raw = fd.raw_inner();
    // SAFETY: `fcntl(fd, F_GETFL)` reads open status flags and validates `fd`.
    let fl = unsafe { ffi::fcntl(raw, ffi::F_GETFL) };
    if fl < 0 {
        return Err(last_os_error());
    }

    if (fl & ffi::O_ACCMODE) == ffi::O_RDONLY {
        return Err(OsError::bad_handle());
    }

    let st = os_fstat(fd)?;
    match mode {
        FallocateMode::Allocate | FallocateMode::KeepSize => {
            let cur_alloc = st.blocks.saturating_mul(512);
            let baseline = if matches!(mode, FallocateMode::Allocate) {
                st.size
            } else {
                cur_alloc.max(st.size)
            };
            let need = end.saturating_sub(baseline);
            if need > 0 {
                let mut fstore = ffi::Fstore {
                    fst_flags: ffi::F_ALLOCATEALL,
                    fst_posmode: ffi::F_PEOFPOSMODE,
                    fst_offset: 0,
                    fst_length: i64::try_from(need).map_err(|_| OsError::invalid_input())?,
                    fst_bytesalloc: 0,
                };
                // SAFETY: Variadic `fcntl(fd, F_PREALLOCATE, &mut fstore)` writes `fst_bytesalloc`.
                let rc = unsafe { ffi::fcntl(raw, ffi::F_PREALLOCATE, &raw mut fstore) };
                if rc != 0 {
                    return Err(last_os_error());
                }
            }

            if matches!(mode, FallocateMode::Allocate) && end > st.size {
                os_ftruncate(fd, end)?;
            }
        }
        FallocateMode::PunchHole => {
            if offset >= st.size {
                return Ok(());
            }

            let st_blk = u64::from(st.blksize);
            let blk = if st_blk >= APFS_BLK && st_blk.is_power_of_two() {
                st_blk
            } else {
                APFS_BLK
            };
            let clamped_end = end.min(st.size);
            let aligned_start = offset.next_multiple_of(blk);
            let aligned_end = clamped_end & !(blk - 1);

            if aligned_start < aligned_end {
                let mut ph = ffi::Fpunchhole {
                    fp_flags: 0,
                    reserved: 0,
                    fp_offset: i64::try_from(aligned_start)
                        .map_err(|_| OsError::invalid_input())?,
                    fp_length: i64::try_from(aligned_end - aligned_start)
                        .map_err(|_| OsError::invalid_input())?,
                };
                // SAFETY: Variadic `fcntl(fd, F_PUNCHHOLE, &mut ph)` deallocates aligned blocks.
                let rc = unsafe { ffi::fcntl(raw, ffi::F_PUNCHHOLE, &raw mut ph) };
                if rc != 0 {
                    return Err(last_os_error());
                }

                if offset < aligned_start {
                    zero_file_range(fd, offset, aligned_start)?;
                }

                if aligned_end < clamped_end {
                    zero_file_range(fd, aligned_end, clamped_end)?;
                }
            } else {
                zero_file_range(fd, offset, clamped_end)?;
            }
        }
    }

    Ok(())
}

pub(crate) fn os_set_cloexec(fd: Fd) -> Result<(), OsError> {
    set_fd_cloexec(fd.raw_inner())
}

#[allow(unsafe_code)]
pub(crate) fn kqueue_create() -> Result<Fd, OsError> {
    // SAFETY: `kqueue()` allocates a fresh kernel event queue descriptor.
    let raw = unsafe { ffi::kqueue() };
    if raw < 0 {
        return Err(last_os_error());
    }

    if let Err(err) = set_fd_cloexec(raw) {
        // SAFETY: Closing freshly created kqueue descriptor on setup error.
        let _ = unsafe { ffi::close(raw) };
        return Err(err);
    }

    Ok(Fd::from_raw_inner(raw))
}

#[allow(unsafe_code)]
pub(crate) fn kevent64_call(
    kq: Fd,
    changes: &[Kevent64],
    events: &mut [Kevent64],
    immediate: bool,
    timeout_ns: Option<u64>,
) -> Result<usize, OsError> {
    let nchanges = c_int::try_from(changes.len()).map_err(|_| OsError::invalid_input())?;
    let nevents = c_int::try_from(events.len()).map_err(|_| OsError::invalid_input())?;
    let flags = if immediate {
        ffi::KEVENT_FLAG_IMMEDIATE
    } else {
        ffi::KEVENT_FLAG_NONE
    };
    let ts_val = timeout_ns.map(|ns| ffi::Timespec {
        tv_sec: i64::try_from(ns / 1_000_000_000).unwrap_or(i64::MAX),
        tv_nsec: (ns % 1_000_000_000).cast_signed(),
    });
    let ts_ptr = ts_val
        .as_ref()
        .map_or(core::ptr::null(), core::ptr::from_ref);
    let ch_ptr = if changes.is_empty() {
        core::ptr::null()
    } else {
        changes.as_ptr()
    };
    let ev_ptr = if events.is_empty() {
        core::ptr::null_mut()
    } else {
        events.as_mut_ptr()
    };

    // SAFETY: `ch_ptr` / `ev_ptr` / `ts_ptr` are valid for `nchanges` / `nevents` / 1 elements.
    let ret = unsafe {
        ffi::kevent64(
            kq.raw_inner(),
            ch_ptr,
            nchanges,
            ev_ptr,
            nevents,
            flags,
            ts_ptr,
        )
    };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned() as usize)
}

#[cfg(not(target_os = "ios"))]
#[allow(unsafe_code)]
pub(crate) fn open_fd_count() -> Result<usize, OsError> {
    // `struct proc_fdinfo` is 8 bytes (`int32_t proc_fd; uint32_t proc_fdtype;`).
    const PROC_FDINFO_SIZE: usize = 8;
    // SAFETY: `getpid` never fails and returns the calling process ID.
    let pid = unsafe { ffi::getpid() };
    // SAFETY: Querying byte size of current process's fd list via `proc_pidinfo(PROC_PIDLISTFDS)`.
    let bytes =
        unsafe { ffi::proc_pidinfo(pid, ffi::PROC_PIDLISTFDS, 0, core::ptr::null_mut(), 0) };
    if bytes < 0 {
        return Err(last_os_error());
    }

    Ok((bytes.cast_unsigned() as usize) / PROC_FDINFO_SIZE)
}

#[allow(unsafe_code)]
fn confstr_path(name: c_int, buf: &mut [u8]) -> Result<usize, OsError> {
    if buf.is_empty() {
        return Err(OsError::invalid_input());
    }

    // Per POSIX `confstr(3)`, clear `errno` so an unset variable (`needed == 0`) does not read
    // a stale thread-local `errno`.
    // SAFETY: `__error()` returns the calling thread's `errno` pointer in `libSystem`.
    let errno_ptr = unsafe { ffi::__error() };
    if !errno_ptr.is_null() {
        // SAFETY: `errno_ptr` points to writable thread-local `c_int`.
        unsafe { *errno_ptr = 0 };
    }

    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    let needed = unsafe { ffi::confstr(name, buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
    if needed == 0 {
        let code = last_raw_errno();
        return Err(if code == 0 {
            OsError::from_carbyne(ErrorKind::NotFound)
        } else {
            OsError::from_darwin(code)
        });
    }

    if needed > buf.len() {
        return Err(OsError::no_space());
    }

    // `confstr` includes the trailing NUL byte in `needed`.
    Ok(needed.saturating_sub(1))
}

pub(crate) fn temp_dir(buf: &mut [u8]) -> Result<usize, OsError> {
    confstr_path(ffi::CS_DARWIN_USER_TEMP_DIR, buf)
}

pub(crate) fn cache_dir(buf: &mut [u8]) -> Result<usize, OsError> {
    match confstr_path(ffi::CS_DARWIN_USER_CACHE_DIR, buf) {
        Ok(n) => Ok(n),
        #[cfg(all(target_os = "ios", target_abi = "sim"))]
        Err(err) if !matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::NoSpace) => {
            // Bare `simctl spawn` executables lack an app container's `DARWIN_USER_CACHE_DIR`.
            temp_dir(buf)
        }
        Err(err) => Err(err),
    }
}

#[allow(unsafe_code)]
pub(crate) fn os_exit(code: i32) -> ! {
    // SAFETY: `_exit` terminates the process immediately without running C `atexit` handlers.
    unsafe { ffi::_exit(code) }
}

#[allow(unsafe_code)]
pub(crate) fn os_abort() -> ! {
    // SAFETY: `abort()` triggers SIGABRT so macOS/iOS CrashReporter captures a crash report (D3).
    unsafe { ffi::abort() }
}

#[cfg(all(not(test), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub(crate) fn abort() -> ! {
    // SAFETY: Terminates the process via `SIGABRT` so CrashReporter records a crash report.
    unsafe { ffi::abort() }
}

pub(crate) fn ensure_page_aligned(page_size: usize) -> Result<(), OsError> {
    let os_pg = os_page_size();
    if page_size < os_pg || !page_size.is_multiple_of(os_pg) {
        return Err(OsError::invalid_input());
    }

    Ok(())
}

const fn prot_to_darwin(prot: MemProt) -> c_int {
    let mut bits: c_int = 0;
    if prot.contains_read() {
        bits |= 0x1;
    }

    if prot.contains_write() {
        bits |= 0x2;
    }

    bits
}

#[allow(unsafe_code)]
pub(crate) fn mem_reserve(len: usize, prot: MemProt) -> Result<NonNull<u8>, OsError> {
    // SAFETY: Anonymous private `mmap` creates a disjoint mapping without mutating live Rust state.
    let raw = unsafe {
        ffi::mmap(
            core::ptr::null_mut(),
            len,
            prot_to_darwin(prot),
            ffi::MAP_PRIVATE | ffi::MAP_ANON,
            -1,
            0,
        )
    };

    if raw == ffi::MAP_FAILED {
        return Err(last_os_error());
    }

    NonNull::new(raw.cast::<u8>()).ok_or_else(OsError::out_of_memory)
}

/// # Safety
///
/// `[ptr..ptr + len]` must be page-aligned and belong to a mapping owned by the caller.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_protect(
    ptr: NonNull<u8>,
    len: usize,
    prot: MemProt,
) -> Result<(), OsError> {
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is a valid owned page-aligned mapping span.
    let ret = unsafe { ffi::mprotect(ptr.as_ptr().cast(), len, prot_to_darwin(prot)) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

/// # Safety
///
/// `[ptr..ptr + len]` must belong to a mapping owned by the caller.
#[allow(unsafe_code)]
pub(crate) const unsafe fn mem_advise(
    _ptr: NonNull<u8>,
    _len: usize,
    advice: MemAdvice,
) -> Result<(), OsError> {
    match advice {
        MemAdvice::PopulateWrite => Err(OsError::unsupported()),
        MemAdvice::TransparentHugePage | MemAdvice::DontDump => Ok(()),
    }
}

/// # Safety
///
/// `[ptr..ptr + len]` must belong to a valid mapping owned by the caller.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_lock(
    ptr: NonNull<u8>,
    len: usize,
    _on_fault: bool,
) -> Result<(), OsError> {
    // SAFETY: `mlock` pins pages into RAM without modifying memory contents.
    let ret = unsafe { ffi::mlock(ptr.as_ptr().cast(), len) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

/// # Safety
///
/// `[ptr..ptr + len]` must be a page-aligned mapping exclusively owned by the caller with no live borrows.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_unmap(ptr: NonNull<u8>, len: usize) -> Result<(), OsError> {
    // SAFETY: Caller guarantees exclusive ownership and no live references into `[ptr..ptr + len]`.
    let ret = unsafe { ffi::munmap(ptr.as_ptr().cast(), len) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

/// Darwin clock handle backed by `libSystem` (`clock_gettime_nsec_np` / `clock_gettime`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct OsClockSource;

#[allow(clippy::unused_self)]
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

    #[inline]
    pub(crate) fn now_nanos_os(self, clock: ClockId) -> Result<u64, OsError> {
        clock_now_nanos(clock)
    }

    #[inline]
    pub(crate) fn wall_clock_os(self) -> Result<(i64, u32), OsError> {
        clock_wall()
    }
}

#[allow(unsafe_code)]
pub(crate) fn clock_now_nanos(clock: ClockId) -> Result<u64, OsError> {
    let raw_id = match clock {
        ClockId::Monotonic => ffi::CLOCK_UPTIME_RAW,
        ClockId::Boot => ffi::CLOCK_MONOTONIC_RAW,
        ClockId::Wall => ffi::CLOCK_REALTIME,
    };

    // SAFETY: Valid Darwin clock ID; returns `0` and sets `errno` on failure.
    let ns = unsafe { ffi::clock_gettime_nsec_np(raw_id) };
    if ns == 0 {
        return Err(last_os_error());
    }

    Ok(ns)
}

#[allow(unsafe_code)]
pub(crate) fn clock_wall() -> Result<(i64, u32), OsError> {
    let mut ts = ffi::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    // SAFETY: `ts` is a valid writable `struct timespec`.
    let ret = unsafe { ffi::clock_gettime(ffi::CLOCK_REALTIME, &raw mut ts) };
    if ret != 0 {
        return Err(last_os_error());
    }

    let nsec = u32::try_from(ts.tv_nsec).map_err(|_| OsError::invalid_input())?;
    if nsec >= 1_000_000_000 {
        return Err(OsError::invalid_input());
    }

    Ok((ts.tv_sec, nsec))
}

#[allow(unsafe_code)]
pub(crate) fn entropy_read(buf: &mut [u8]) -> Result<usize, OsError> {
    if buf.is_empty() {
        return Ok(0);
    }

    #[cfg(target_os = "macos")]
    {
        const MAX_GETENTROPY_LEN: usize = 256;
        let step = buf.len().min(MAX_GETENTROPY_LEN);
        // SAFETY: `buf` is valid for writes of at least `step` bytes, and `step <= 256`.
        let ret = unsafe { ffi::getentropy(buf.as_mut_ptr().cast(), step) };
        if ret != 0 {
            return Err(last_os_error());
        }
        Ok(step)
    }

    #[cfg(target_os = "ios")]
    {
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes; `CCRandomGenerateBytes` is the
        // public iOS CSPRNG API (`<CommonCrypto/CommonRandom.h>`, `libSystem.B.dylib`).
        let status = unsafe { ffi::CCRandomGenerateBytes(buf.as_mut_ptr().cast(), buf.len()) };
        if status != 0 {
            return Err(OsError::new(
                ErrorKind::Io,
                crate::CodeSpace::Darwin,
                status.cast_unsigned(),
            ));
        }
        Ok(buf.len())
    }
}

pub(crate) fn entropy_fill(buf: &mut [u8]) -> Result<(), OsError> {
    #[cfg(target_os = "macos")]
    {
        for chunk in buf.chunks_mut(256) {
            let _ = entropy_read(chunk)?;
        }
        Ok(())
    }

    #[cfg(target_os = "ios")]
    {
        let _ = entropy_read(buf)?;
        Ok(())
    }
}

#[allow(unsafe_code)]
pub(crate) fn os_page_fault_counts() -> Result<PageFaults, OsError> {
    let mut ru = ffi::Rusage {
        ru_utime: ffi::Timeval {
            tv_sec: 0,
            tv_usec: 0,
            _pad: 0,
        },
        ru_stime: ffi::Timeval {
            tv_sec: 0,
            tv_usec: 0,
            _pad: 0,
        },
        ru_maxrss: 0,
        ru_ixrss: 0,
        ru_idrss: 0,
        ru_isrss: 0,
        ru_minflt: 0,
        ru_majflt: 0,
        reserved: [0; 8],
    };

    // SAFETY: `ru` is a valid writable `struct rusage` matching Darwin arm64 ABI.
    let ret = unsafe { ffi::getrusage(ffi::RUSAGE_SELF, &raw mut ru) };
    if ret != 0 {
        return Err(last_os_error());
    }

    let minor = u64::try_from(ru.ru_minflt).map_err(|_| OsError::invalid_input())?;
    let major = u64::try_from(ru.ru_majflt).map_err(|_| OsError::invalid_input())?;
    Ok(PageFaults { minor, major })
}

#[allow(unsafe_code)]
pub(crate) fn wait_on_u32(
    addr: &AtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), OsError> {
    let raw_ptr = core::ptr::from_ref(addr).cast_mut().cast::<c_void>();
    let ret = timeout_ns.map_or_else(
        || {
            // SAFETY: `addr` is an aligned 4-byte atomic word; `os_sync_wait_on_address` only reads it.
            unsafe {
                ffi::os_sync_wait_on_address(
                    raw_ptr,
                    u64::from(expected),
                    size_of::<u32>(),
                    ffi::OS_SYNC_WAIT_ON_ADDRESS_NONE,
                )
            }
        },
        |ns| {
            // SAFETY: `addr` is an aligned 4-byte atomic word; `ns > 0` enforced by caller.
            unsafe {
                ffi::os_sync_wait_on_address_with_timeout(
                    raw_ptr,
                    u64::from(expected),
                    size_of::<u32>(),
                    ffi::OS_SYNC_WAIT_ON_ADDRESS_NONE,
                    ffi::OS_CLOCK_MACH_ABSOLUTE_TIME,
                    ns,
                )
            }
        },
    );

    if ret >= 0 {
        return Ok(());
    }

    let err = last_os_error();
    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
        return Ok(());
    }

    Err(err)
}

#[allow(unsafe_code)]
pub(crate) fn wake_one(addr: &AtomicU32) -> Result<usize, OsError> {
    let raw_ptr = core::ptr::from_ref(addr).cast_mut().cast::<c_void>();
    // SAFETY: `addr` is an aligned 4-byte atomic word.
    let ret = unsafe {
        ffi::os_sync_wake_by_address_any(
            raw_ptr,
            size_of::<u32>(),
            ffi::OS_SYNC_WAKE_BY_ADDRESS_NONE,
        )
    };
    if ret == 0 {
        return Ok(1);
    }

    let raw_err = last_raw_errno();
    if raw_err == ffi::ENOENT {
        return Ok(0);
    }

    Err(OsError::from_darwin(raw_err))
}

#[allow(unsafe_code)]
pub(crate) fn wake_all(addr: &AtomicU32) -> Result<usize, OsError> {
    let raw_ptr = core::ptr::from_ref(addr).cast_mut().cast::<c_void>();
    // SAFETY: `addr` is an aligned 4-byte atomic word.
    let ret = unsafe {
        ffi::os_sync_wake_by_address_all(
            raw_ptr,
            size_of::<u32>(),
            ffi::OS_SYNC_WAKE_BY_ADDRESS_NONE,
        )
    };
    if ret == 0 {
        return Ok(1);
    }

    let raw_err = last_raw_errno();
    if raw_err == ffi::ENOENT {
        return Ok(0);
    }

    Err(OsError::from_darwin(raw_err))
}

const fn qos_to_darwin(qos: QosClass) -> c_uint {
    match qos {
        QosClass::UserInteractive => ffi::QOS_CLASS_USER_INTERACTIVE,
        QosClass::UserInitiated => ffi::QOS_CLASS_USER_INITIATED,
        QosClass::Default => ffi::QOS_CLASS_DEFAULT,
        QosClass::Utility => ffi::QOS_CLASS_UTILITY,
        QosClass::Background => ffi::QOS_CLASS_BACKGROUND,
    }
}

#[allow(unsafe_code)]
pub(crate) fn set_current_qos(qos: QosClass) -> Result<(), OsError> {
    // SAFETY: Sets the calling thread's QoS class via `libSystem`.
    let ret = unsafe { ffi::pthread_set_qos_class_self_np(qos_to_darwin(qos), 0) };
    if ret != 0 {
        return Err(OsError::from_darwin(ret));
    }

    Ok(())
}

#[derive(Debug)]
pub(crate) struct OsThreadHandle {
    pthread: ffi::PthreadT,
}

// SAFETY: `pthread_t` is an opaque OS thread handle transferable across threads for `pthread_join`.
#[allow(unsafe_code)]
unsafe impl Send for OsThreadHandle {}

impl OsThreadHandle {
    #[allow(unsafe_code)]
    pub(crate) fn join(self) -> Result<(), OsError> {
        // SAFETY: `self.pthread` was created by `pthread_create` and is joined at most once.
        let ret = unsafe { ffi::pthread_join(self.pthread, core::ptr::null_mut()) };
        if ret != 0 {
            return Err(OsError::from_darwin(ret));
        }

        Ok(())
    }
}

#[allow(unsafe_code)]
extern "C" fn darwin_thread_trampoline(ctx: *mut c_void) -> *mut c_void {
    if !ctx.is_null() {
        // SAFETY: `ctx` points to a valid caller-pinned `ThreadStart` stored on the thread's stack.
        let start = unsafe { *ctx.cast::<ThreadStart>() };
        let _ = (start.entry)(start.arg);
    }

    core::ptr::null_mut()
}

/// # Safety
///
/// Caller guarantees `[stack_base..stack_base + stack_size)` is page-aligned writable memory
/// remaining alive until `OsThreadHandle::join`, and `start` remains valid until child exit.
#[allow(unsafe_code)]
pub(crate) unsafe fn thread_spawn_on_stack(
    stack_base: *mut u8,
    stack_size: usize,
    _tid_slot: &AtomicU32,
    start: *const ThreadStart,
) -> Result<OsThreadHandle, OsError> {
    let pg = os_page_size();
    if stack_base.is_null()
        || !stack_base.addr().is_multiple_of(pg)
        || stack_size < pg
        || !stack_size.is_multiple_of(pg)
    {
        return Err(OsError::invalid_input());
    }

    let mut attr = ffi::PthreadAttr {
        sig: 0,
        opaque: [0; 56],
    };

    // SAFETY: `attr` is valid writable storage for `pthread_attr_t`.
    let init_rc = unsafe { ffi::pthread_attr_init(&raw mut attr) };
    if init_rc != 0 {
        return Err(OsError::from_darwin(init_rc));
    }

    // SAFETY: `stack_base` and `stack_size` are full OS page multiples owned by the caller.
    let stack_rc =
        unsafe { ffi::pthread_attr_setstack(&raw mut attr, stack_base.cast(), stack_size) };
    if stack_rc != 0 {
        // SAFETY: Destroying initialized `pthread_attr_t`.
        let _ = unsafe { ffi::pthread_attr_destroy(&raw mut attr) };
        return Err(OsError::from_darwin(stack_rc));
    }

    // Run shard and worker threads at `QOS_CLASS_USER_INITIATED` by default (E18).
    // SAFETY: `attr` is initialized and `QOS_CLASS_USER_INITIATED` is a valid QoS class.
    let qos_rc = unsafe {
        ffi::pthread_attr_set_qos_class_np(&raw mut attr, ffi::QOS_CLASS_USER_INITIATED, 0)
    };
    if qos_rc != 0 {
        // SAFETY: Destroying initialized `pthread_attr_t`.
        let _ = unsafe { ffi::pthread_attr_destroy(&raw mut attr) };
        return Err(OsError::from_darwin(qos_rc));
    }

    let mut pthread: ffi::PthreadT = core::ptr::null_mut();
    // SAFETY: `attr` is valid, `darwin_thread_trampoline` matches C `void* (*)(void*)`, and
    // `start` remains valid until `pthread_join` returns.
    let create_rc = unsafe {
        ffi::pthread_create(
            &raw mut pthread,
            &raw const attr,
            darwin_thread_trampoline,
            start.cast_mut().cast(),
        )
    };

    // SAFETY: Destroying initialized `pthread_attr_t` after `pthread_create`.
    let _ = unsafe { ffi::pthread_attr_destroy(&raw mut attr) };

    if create_rc != 0 {
        return Err(OsError::from_darwin(create_rc));
    }

    Ok(OsThreadHandle { pthread })
}

#[allow(unsafe_code)]
pub(crate) fn thread_set_current_name(name: &CStr) -> Result<(), OsError> {
    // SAFETY: `name` is a valid NUL-terminated C string.
    let ret = unsafe { ffi::pthread_setname_np(name.as_ptr()) };
    if ret != 0 {
        return Err(OsError::from_darwin(ret));
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn thread_current_tid() -> u64 {
    let mut tid = 0u64;
    // SAFETY: Passing NULL queries the calling thread's unique 64-bit ID.
    let _ = unsafe { ffi::pthread_threadid_np(core::ptr::null_mut(), &raw mut tid) };
    tid
}

#[allow(unsafe_code)]
pub(crate) fn thread_yield_now() {
    // SAFETY: `sched_yield` takes no arguments and yields the calling thread.
    let _ = unsafe { ffi::sched_yield() };
}

#[allow(unsafe_code)]
fn sysctl_u32(name: &CStr) -> Option<u32> {
    let mut val: u32 = 0;
    let mut len = size_of::<u32>();
    // SAFETY: `name` is a NUL-terminated C string; `val` and `len` are valid stack locals.
    let ret = unsafe {
        ffi::sysctlbyname(
            name.as_ptr(),
            (&raw mut val).cast(),
            &raw mut len,
            core::ptr::null(),
            0,
        )
    };
    if ret == 0 && len == size_of::<u32>() {
        Some(val)
    } else {
        None
    }
}

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn discover_topology(config: TopologyConfig) -> TopologyMap {
    let nlevels = sysctl_u32(c"hw.nperflevels").unwrap_or(0);
    let mut candidates = [CoreInfo {
        shard_id: crate::ShardId::ZERO,
        cpu_id: 0,
        smt_primary_cpu: 0,
        core_id: 0,
        package_id: 0,
        ccx_id: 0,
        numa_node: 0,
        capacity: 1024,
        raw_perf: 1024,
        is_performance_core: true,
    }; MAX_SHARDS];
    let mut count = 0usize;

    if nlevels >= 2 {
        let p_cores = sysctl_u32(c"hw.perflevel0.physicalcpu").unwrap_or(0) as usize;
        let e_cores = sysctl_u32(c"hw.perflevel1.physicalcpu").unwrap_or(0) as usize;

        for _ in 0..p_cores {
            if count >= MAX_SHARDS {
                break;
            }

            if let Some(slot) = candidates.get_mut(count) {
                let id = count as u16;
                *slot = CoreInfo {
                    shard_id: crate::ShardId::new(id),
                    cpu_id: id,
                    smt_primary_cpu: id,
                    core_id: id,
                    package_id: 0,
                    ccx_id: 0,
                    numa_node: 0,
                    capacity: 1024,
                    raw_perf: 1024,
                    is_performance_core: true,
                };
                count += 1;
            }
        }

        for _ in 0..e_cores {
            if count >= MAX_SHARDS {
                break;
            }

            if let Some(slot) = candidates.get_mut(count) {
                let id = count as u16;
                *slot = CoreInfo {
                    shard_id: crate::ShardId::new(id),
                    cpu_id: id,
                    smt_primary_cpu: id,
                    core_id: id,
                    package_id: 0,
                    ccx_id: 1,
                    numa_node: 0,
                    capacity: 512,
                    raw_perf: 512,
                    is_performance_core: false,
                };
                count += 1;
            }
        }
    }

    if count == 0 {
        let phys = sysctl_u32(c"hw.physicalcpu")
            .or_else(|| sysctl_u32(c"hw.logicalcpu"))
            .unwrap_or(1) as usize;
        for _ in 0..phys.min(MAX_SHARDS) {
            if let Some(slot) = candidates.get_mut(count) {
                let id = count as u16;
                *slot = CoreInfo {
                    shard_id: crate::ShardId::new(id),
                    cpu_id: id,
                    smt_primary_cpu: id,
                    core_id: id,
                    package_id: 0,
                    ccx_id: 0,
                    numa_node: 0,
                    capacity: 1024,
                    raw_perf: 1024,
                    is_performance_core: true,
                };
                count += 1;
            }
        }
    }

    let Some(slice) = candidates.get(..count) else {
        return SINGLE_SHARD_TOPOLOGY;
    };

    TopologyMap::from_cores(slice, config)
}

#[allow(unsafe_code)]
fn set_sockopt_int(fd: Fd, level: c_int, opt: c_int, val: c_int) -> Result<(), OsError> {
    const OPT_LEN: u32 = 4;
    const _: () = assert!(size_of::<c_int>() == OPT_LEN as usize);
    // SAFETY: `val` is a valid 4-byte `c_int` matching `OPT_LEN`.
    let ret =
        unsafe { ffi::setsockopt(fd.raw_inner(), level, opt, (&raw const val).cast(), OPT_LEN) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn net_socket(
    domain: SocketDomain,
    ty: SocketType,
    protocol: SocketProtocol,
    flags: SocketFlags,
) -> Result<Fd, OsError> {
    let dom = match domain {
        SocketDomain::Ipv4 => ffi::AF_INET,
        SocketDomain::Ipv6 => ffi::AF_INET6,
    };
    let sock_ty = match ty {
        SocketType::Stream => ffi::SOCK_STREAM,
        SocketType::Datagram => ffi::SOCK_DGRAM,
    };
    let proto = match protocol {
        SocketProtocol::Default => 0,
        SocketProtocol::Tcp => ffi::IPPROTO_TCP,
        SocketProtocol::Udp => ffi::IPPROTO_UDP,
    };

    // SAFETY: Creating a socket descriptor cannot violate Rust memory safety.
    let raw = unsafe { ffi::socket(dom, sock_ty, proto) };
    if raw < 0 {
        return Err(last_os_error());
    }

    let fd = Fd::from_raw_inner(raw);

    // Suppress SIGPIPE on every newly created Darwin socket (E21).
    if let Err(err) = set_sockopt_int(fd, ffi::SOL_SOCKET, ffi::SO_NOSIGPIPE, 1) {
        let _ = os_close(fd);
        return Err(err);
    }

    if flags.contains(SocketFlags::CLOEXEC)
        && let Err(err) = set_fd_cloexec(raw)
    {
        let _ = os_close(fd);
        return Err(err);
    }

    if flags.contains(SocketFlags::NONBLOCK)
        && let Err(err) = set_fd_nonblock(raw)
    {
        let _ = os_close(fd);
        return Err(err);
    }

    Ok(fd)
}

pub(crate) fn net_set_reuseaddr(fd: Fd, enabled: bool) -> Result<(), OsError> {
    set_sockopt_int(fd, ffi::SOL_SOCKET, ffi::SO_REUSEADDR, c_int::from(enabled))
}

pub(crate) fn net_set_reuseport(fd: Fd, enabled: bool) -> Result<(), OsError> {
    set_sockopt_int(fd, ffi::SOL_SOCKET, ffi::SO_REUSEPORT, c_int::from(enabled))
}

pub(crate) fn net_set_v6only(fd: Fd, enabled: bool) -> Result<(), OsError> {
    set_sockopt_int(
        fd,
        ffi::IPPROTO_IPV6,
        ffi::IPV6_V6ONLY,
        c_int::from(enabled),
    )
}

pub(crate) fn net_set_nodelay(fd: Fd, enabled: bool) -> Result<(), OsError> {
    set_sockopt_int(fd, ffi::IPPROTO_TCP, ffi::TCP_NODELAY, c_int::from(enabled))
}

pub(crate) fn net_set_keepalive(fd: Fd, enabled: bool) -> Result<(), OsError> {
    set_sockopt_int(fd, ffi::SOL_SOCKET, ffi::SO_KEEPALIVE, c_int::from(enabled))
}

#[allow(unsafe_code)]
pub(crate) fn net_set_linger(fd: Fd, linger_secs: Option<u16>) -> Result<(), OsError> {
    #[repr(C)]
    struct Linger {
        l_onoff: c_int,
        l_linger: c_int,
    }

    let lg = linger_secs.map_or(
        Linger {
            l_onoff: 0,
            l_linger: 0,
        },
        |secs| Linger {
            l_onoff: 1,
            l_linger: c_int::from(secs),
        },
    );
    let len = u32::try_from(size_of::<Linger>()).unwrap_or(8);
    // SAFETY: `lg` is a valid 8-byte `struct linger` for the duration of `setsockopt`.
    let rc = unsafe {
        ffi::setsockopt(
            fd.raw_inner(),
            ffi::SOL_SOCKET,
            ffi::SO_LINGER,
            (&raw const lg).cast(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_os_error())
    }
}

fn encode_darwin_sockaddr(addr: OsSockAddr, buf: &mut [u8; 28]) -> u32 {
    buf.fill(0);
    match addr {
        OsSockAddr::V4 { ip, port } => {
            let [p0, p1] = port.to_be_bytes();
            if let Some(s) = buf.get_mut(..16) {
                s.copy_from_slice(&[
                    16, 2, p0, p1, ip[0], ip[1], ip[2], ip[3], 0, 0, 0, 0, 0, 0, 0, 0,
                ]);
            }

            16
        }
        OsSockAddr::V6 {
            ip,
            port,
            flowinfo,
            scope_id,
        } => {
            let [p0, p1] = port.to_be_bytes();
            let [f0, f1, f2, f3] = flowinfo.to_be_bytes();
            let [s0, s1, s2, s3] = scope_id.to_ne_bytes();
            if let Some(h) = buf.get_mut(0..8) {
                h.copy_from_slice(&[28, 30, p0, p1, f0, f1, f2, f3]);
            }

            if let Some(a) = buf.get_mut(8..24) {
                a.copy_from_slice(&ip);
            }

            if let Some(sc) = buf.get_mut(24..28) {
                sc.copy_from_slice(&[s0, s1, s2, s3]);
            }

            28
        }
    }
}

fn decode_darwin_sockaddr(buf: &[u8], len: u32) -> Result<OsSockAddr, OsError> {
    let slice = buf.get(..len as usize).ok_or_else(OsError::invalid_input)?;
    let family = *slice.get(1).ok_or_else(OsError::invalid_input)?;
    match i32::from(family) {
        ffi::AF_INET => {
            let b: [u8; 16] = slice
                .get(..16)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(OsError::invalid_input)?;
            Ok(OsSockAddr::V4 {
                ip: [b[4], b[5], b[6], b[7]],
                port: u16::from_be_bytes([b[2], b[3]]),
            })
        }
        ffi::AF_INET6 => {
            let b: [u8; 28] = slice
                .get(..28)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(OsError::invalid_input)?;
            let ip: [u8; 16] = b
                .get(8..24)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(OsError::invalid_input)?;
            Ok(OsSockAddr::V6 {
                ip,
                port: u16::from_be_bytes([b[2], b[3]]),
                flowinfo: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                scope_id: u32::from_ne_bytes([b[24], b[25], b[26], b[27]]),
            })
        }
        _ => Err(OsError::unsupported()),
    }
}

#[allow(unsafe_code)]
pub(crate) fn net_bind(fd: Fd, addr: OsSockAddr) -> Result<(), OsError> {
    let mut raw = [0u8; 28];
    let len = encode_darwin_sockaddr(addr, &mut raw);
    // SAFETY: `raw` is valid for reads of `len` bytes matching Darwin `sockaddr_in`/`sockaddr_in6`.
    let ret = unsafe { ffi::bind(fd.raw_inner(), raw.as_ptr().cast(), len) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn net_listen(fd: Fd, backlog: u32) -> Result<(), OsError> {
    let bl = c_int::try_from(backlog).unwrap_or(c_int::MAX);
    // SAFETY: `listen` takes a descriptor and backlog integer.
    let ret = unsafe { ffi::listen(fd.raw_inner(), bl) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn net_local_addr(fd: Fd) -> Result<OsSockAddr, OsError> {
    let mut raw = [0u8; 128];
    let mut len = 128u32;
    // SAFETY: `raw` is valid for writes of `128` bytes.
    let ret = unsafe { ffi::getsockname(fd.raw_inner(), raw.as_mut_ptr().cast(), &raw mut len) };
    if ret != 0 {
        return Err(last_os_error());
    }

    decode_darwin_sockaddr(&raw, len)
}

#[allow(unsafe_code)]
pub(crate) fn net_peer_addr(fd: Fd) -> Result<OsSockAddr, OsError> {
    let mut raw = [0u8; 128];
    let mut len = 128u32;
    // SAFETY: `raw` is valid for writes of `128` bytes.
    let ret = unsafe { ffi::getpeername(fd.raw_inner(), raw.as_mut_ptr().cast(), &raw mut len) };
    if ret != 0 {
        return Err(last_os_error());
    }

    decode_darwin_sockaddr(&raw, len)
}

#[allow(unsafe_code)]
pub(crate) fn net_accept(fd: Fd) -> Result<(Fd, Option<OsSockAddr>), OsError> {
    let mut raw_addr = [0u8; 128];
    let mut addr_len = 128u32;
    // SAFETY: `raw_addr` is valid for writes of `128` bytes.
    let client = unsafe {
        ffi::accept(
            fd.raw_inner(),
            raw_addr.as_mut_ptr().cast(),
            &raw mut addr_len,
        )
    };
    if client < 0 {
        return Err(last_os_error());
    }

    #[cfg(feature = "hosted")]
    if let Err(err) = set_fd_cloexec(client) {
        // SAFETY: Closing freshly accepted descriptor on `FD_CLOEXEC` setup failure.
        let _ = unsafe { ffi::close(client) };
        return Err(err);
    }

    let peer = decode_darwin_sockaddr(&raw_addr, addr_len).ok();
    Ok((Fd::from_raw_inner(client), peer))
}

/// Initiates a non-blocking TCP connection. Returns `Ok(true)` if connected immediately, or
/// `Ok(false)` if in progress (`EINPROGRESS`, caller should await `EVFILT_WRITE` + `SO_ERROR`).
#[allow(unsafe_code)]
pub(crate) fn net_connect(fd: Fd, addr: OsSockAddr) -> Result<bool, OsError> {
    let mut raw = [0u8; 28];
    let len = encode_darwin_sockaddr(addr, &mut raw);
    // SAFETY: `raw` holds a valid Darwin `sockaddr_in`/`sockaddr_in6` of `len` bytes.
    let ret = unsafe { ffi::connect(fd.raw_inner(), raw.as_ptr().cast(), len) };
    if ret == 0 {
        return Ok(true);
    }

    let raw_err = last_raw_errno();
    if raw_err == ffi::EINPROGRESS {
        return Ok(false);
    }

    Err(OsError::from_darwin(raw_err))
}

#[allow(unsafe_code)]
pub(crate) fn net_take_so_error(fd: Fd) -> Result<(), OsError> {
    const _: () = assert!(size_of::<c_int>() == 4);
    let mut err_val: c_int = 0;
    let mut opt_len: u32 = 4;
    // SAFETY: `err_val` is a valid 4-byte `c_int` matching `opt_len`.
    let ret = unsafe {
        ffi::getsockopt(
            fd.raw_inner(),
            ffi::SOL_SOCKET,
            ffi::SO_ERROR,
            (&raw mut err_val).cast(),
            &raw mut opt_len,
        )
    };
    if ret != 0 {
        return Err(last_os_error());
    }

    if err_val != 0 {
        return Err(OsError::from_darwin(err_val));
    }

    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn net_recv(fd: Fd, buf: &mut [u8], flags: u32) -> Result<usize, OsError> {
    let fl = c_int::try_from(flags).map_err(|_| OsError::invalid_input())?;
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    let ret = unsafe { ffi::recv(fd.raw_inner(), buf.as_mut_ptr().cast(), buf.len(), fl) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn net_send(fd: Fd, buf: &[u8], flags: u32) -> Result<usize, OsError> {
    let fl = c_int::try_from(flags).map_err(|_| OsError::invalid_input())? | ffi::MSG_NOSIGNAL;
    // SAFETY: `buf` is valid for reads of `buf.len()` bytes.
    let ret = unsafe { ffi::send(fd.raw_inner(), buf.as_ptr().cast(), buf.len(), fl) };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn net_recvfrom(
    fd: Fd,
    buf: &mut [u8],
    flags: u32,
) -> Result<(usize, Option<OsSockAddr>), OsError> {
    let fl = c_int::try_from(flags).map_err(|_| OsError::invalid_input())?;
    let mut raw_addr = [0u8; 128];
    let mut addr_len = 128u32;
    // SAFETY: `buf` and `raw_addr` are valid writable spans.
    let ret = unsafe {
        ffi::recvfrom(
            fd.raw_inner(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            fl,
            raw_addr.as_mut_ptr().cast(),
            &raw mut addr_len,
        )
    };
    if ret < 0 {
        return Err(last_os_error());
    }

    let peer = decode_darwin_sockaddr(&raw_addr, addr_len).ok();
    Ok((ret.cast_unsigned(), peer))
}

#[allow(unsafe_code)]
pub(crate) fn net_sendto(
    fd: Fd,
    buf: &[u8],
    addr: OsSockAddr,
    flags: u32,
) -> Result<usize, OsError> {
    let fl = c_int::try_from(flags).map_err(|_| OsError::invalid_input())? | ffi::MSG_NOSIGNAL;
    let mut raw = [0u8; 28];
    let addr_len = encode_darwin_sockaddr(addr, &mut raw);
    // SAFETY: `buf` and `raw[..addr_len]` are valid readable spans.
    let ret = unsafe {
        ffi::sendto(
            fd.raw_inner(),
            buf.as_ptr().cast(),
            buf.len(),
            fl,
            raw.as_ptr().cast(),
            addr_len,
        )
    };
    if ret < 0 {
        return Err(last_os_error());
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub(crate) fn net_shutdown(fd: Fd, how: u8) -> Result<(), OsError> {
    let darwin_how = match how {
        0 => ffi::SHUT_RD,
        1 => ffi::SHUT_WR,
        2 => ffi::SHUT_RDWR,
        _ => return Err(OsError::invalid_input()),
    };
    // SAFETY: `shutdown` takes a socket descriptor and validated shutdown direction.
    let ret = unsafe { ffi::shutdown(fd.raw_inner(), darwin_how) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub(crate) fn signal_send_pid(pid: u32, signal: Signal) -> Result<(), OsError> {
    let pid_i32 = c_int::try_from(pid).map_err(|_| OsError::invalid_input())?;
    if pid_i32 <= 0 {
        return Err(OsError::invalid_input());
    }

    // SAFETY: `kill` sends a validated Darwin signal number to positive `pid_i32`.
    let ret = unsafe { ffi::kill(pid_i32, signal.to_darwin_signo()) };
    if ret != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub(crate) fn signal_send_self(signal: Signal) -> Result<(), OsError> {
    signal_send_pid(process_current_pid(), signal)
}

#[cfg(not(target_os = "ios"))]
#[derive(Debug)]
pub(crate) struct ProcessHandleInner {
    pid: c_int,
}

#[cfg(not(target_os = "ios"))]
impl ProcessHandleInner {
    #[inline]
    pub(crate) const fn pid(&self) -> u32 {
        if self.pid > 0 {
            self.pid.cast_unsigned()
        } else {
            0
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn send_signal(&self, signal: Signal) -> Result<(), OsError> {
        if self.pid <= 0 {
            return Err(OsError::from_carbyne(ErrorKind::NotFound));
        }

        // SAFETY: `ProcessHandle` guarantees this child has not been reaped yet so `pid` cannot be recycled.
        let ret = unsafe { ffi::kill(self.pid, signal.to_darwin_signo()) };
        if ret != 0 {
            return Err(last_os_error());
        }

        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn try_wait(&mut self) -> Result<Option<ChildExitStatus>, OsError> {
        let mut status: c_int = 0;
        // SAFETY: Non-blocking `waitpid` on owned unreaped child PID.
        let ret = unsafe { ffi::waitpid(self.pid, &raw mut status, ffi::WNOHANG) };
        if ret < 0 {
            return Err(last_os_error());
        }

        if ret == 0 {
            return Ok(None);
        }

        Ok(Some(decode_darwin_wait_status(status)))
    }

    #[allow(unsafe_code)]
    pub(crate) fn wait(&mut self) -> Result<ChildExitStatus, OsError> {
        loop {
            let mut status: c_int = 0;
            // SAFETY: Blocking `waitpid` on owned unreaped child PID.
            let ret = unsafe { ffi::waitpid(self.pid, &raw mut status, 0) };
            if ret < 0 {
                let err = last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }

                return Err(err);
            }

            return Ok(decode_darwin_wait_status(status));
        }
    }

    #[allow(clippy::unused_self, clippy::needless_pass_by_ref_mut)]
    pub(crate) const fn close_handle(&mut self) {}
}

#[cfg(not(target_os = "ios"))]
const fn decode_darwin_wait_status(status: c_int) -> ChildExitStatus {
    let sig = status & 0x7f;
    if sig == 0 {
        ChildExitStatus::Exited((status >> 8) & 0xff)
    } else {
        ChildExitStatus::Signaled(sig)
    }
}

#[cfg(not(target_os = "ios"))]
#[allow(unsafe_code)]
pub(crate) fn process_current_pid() -> u32 {
    // SAFETY: `getpid` never fails and returns the calling process ID.
    u32::try_from(unsafe { ffi::getpid() }).unwrap_or(0)
}

#[cfg(not(target_os = "ios"))]
#[allow(unsafe_code)]
pub(crate) fn process_parent_pid() -> u32 {
    // SAFETY: `getppid` never fails and returns the parent process ID.
    u32::try_from(unsafe { ffi::getppid() }).unwrap_or(0)
}

#[cfg(not(target_os = "ios"))]
#[derive(Debug, Clone, Copy)]
pub struct DarwinSpawnSpec<'a> {
    pub path: &'a CStr,
    pub argv: &'a [CStrPtr<'a>],
    pub envp: &'a [CStrPtr<'a>],
    pub stdin_fd: Option<Fd>,
    pub stdout_fd: Option<Fd>,
    pub stderr_fd: Option<Fd>,
    pub cwd_fd: Option<Fd>,
    pub child_sigmask: SignalSet,
}

#[cfg(not(target_os = "ios"))]
#[allow(unsafe_code, clippy::too_many_lines)]
pub(crate) fn posix_spawn_child(spec: &DarwinSpawnSpec<'_>) -> Result<u32, OsError> {
    struct ActionsGuard {
        raw: ffi::PosixSpawnFileActions,
    }

    impl Drop for ActionsGuard {
        fn drop(&mut self) {
            // SAFETY: `self.raw` was initialized by `posix_spawn_file_actions_init`.
            let _ = unsafe { ffi::posix_spawn_file_actions_destroy(&raw mut self.raw) };
        }
    }

    struct AttrGuard {
        raw: ffi::PosixSpawnAttr,
    }

    impl Drop for AttrGuard {
        fn drop(&mut self) {
            // SAFETY: `self.raw` was initialized by `posix_spawnattr_init`.
            let _ = unsafe { ffi::posix_spawnattr_destroy(&raw mut self.raw) };
        }
    }

    if spec.argv.last().is_none_or(|p| !p.is_null())
        || spec.envp.last().is_none_or(|p| !p.is_null())
    {
        return Err(OsError::invalid_input());
    }

    let mut actions_raw: ffi::PosixSpawnFileActions = core::ptr::null_mut();
    // SAFETY: `actions_raw` is a valid out-pointer.
    let rc = unsafe { ffi::posix_spawn_file_actions_init(&raw mut actions_raw) };
    if rc != 0 {
        return Err(OsError::from_darwin(rc));
    }
    let mut actions = ActionsGuard { raw: actions_raw };

    let mut attr_raw: ffi::PosixSpawnAttr = core::ptr::null_mut();
    // SAFETY: `attr_raw` is a valid out-pointer.
    let rc = unsafe { ffi::posix_spawnattr_init(&raw mut attr_raw) };
    if rc != 0 {
        return Err(OsError::from_darwin(rc));
    }
    let mut attr = AttrGuard { raw: attr_raw };

    let spawn_flags =
        ffi::POSIX_SPAWN_CLOEXEC_DEFAULT | ffi::POSIX_SPAWN_SETSIGMASK | ffi::POSIX_SPAWN_SETSIGDEF;
    // SAFETY: `attr.raw` is initialized.
    let rc = unsafe { ffi::posix_spawnattr_setflags(&raw mut attr.raw, spawn_flags) };
    if rc != 0 {
        return Err(OsError::from_darwin(rc));
    }

    let mut sigmask: u32 = 0;
    for sig in Signal::ALL {
        if spec.child_sigmask.contains(*sig) {
            let signo = sig.to_darwin_signo();
            if (1..=32).contains(&signo) {
                sigmask |= 1u32 << (signo - 1);
            }
        }
    }
    // SAFETY: `attr.raw` is initialized; `sigmask` is a valid `sigset_t`.
    let rc = unsafe { ffi::posix_spawnattr_setsigmask(&raw mut attr.raw, &raw const sigmask) };
    if rc != 0 {
        return Err(OsError::from_darwin(rc));
    }

    // Reset all maskable signals to `SIG_DFL` in the child (undoing any parent `SIG_IGN`).
    let sigdefault: u32 = !0u32;
    // SAFETY: `attr.raw` is initialized; `sigdefault` is a valid `sigset_t`.
    let rc =
        unsafe { ffi::posix_spawnattr_setsigdefault(&raw mut attr.raw, &raw const sigdefault) };
    if rc != 0 {
        return Err(OsError::from_darwin(rc));
    }

    for (target_fd, opt_src) in [
        (0i32, spec.stdin_fd),
        (1i32, spec.stdout_fd),
        (2i32, spec.stderr_fd),
    ] {
        let rc = match opt_src {
            None => {
                // SAFETY: `actions.raw` is initialized; inherit parent stdio descriptor.
                unsafe {
                    ffi::posix_spawn_file_actions_addinherit_np(&raw mut actions.raw, target_fd)
                }
            }
            Some(src) if src.raw_inner() == target_fd => {
                // SAFETY: `actions.raw` is initialized; keep descriptor across `CLOEXEC_DEFAULT`.
                unsafe {
                    ffi::posix_spawn_file_actions_addinherit_np(&raw mut actions.raw, target_fd)
                }
            }
            Some(src) => {
                // SAFETY: `actions.raw` is initialized; `dup2` clears `FD_CLOEXEC` on `target_fd`.
                unsafe {
                    ffi::posix_spawn_file_actions_adddup2(
                        &raw mut actions.raw,
                        src.raw_inner(),
                        target_fd,
                    )
                }
            }
        };
        if rc != 0 {
            return Err(OsError::from_darwin(rc));
        }
    }

    if let Some(dir_fd) = spec.cwd_fd {
        // SAFETY: `actions.raw` is initialized; `dir_fd` is a valid open directory descriptor.
        let rc = unsafe {
            ffi::posix_spawn_file_actions_addfchdir_np(&raw mut actions.raw, dir_fd.raw_inner())
        };
        if rc != 0 {
            return Err(OsError::from_darwin(rc));
        }
    }

    let mut pid: c_int = 0;
    // SAFETY: `spec.path` is NUL-terminated; `spec.argv` and `spec.envp` are NULL-terminated
    // pointer tables of NUL-terminated strings; `actions.raw` and `attr.raw` are initialized.
    let rc = unsafe {
        ffi::posix_spawn(
            &raw mut pid,
            spec.path.as_ptr(),
            &raw const actions.raw,
            &raw const attr.raw,
            spec.argv.as_ptr().cast::<*mut c_char>(),
            spec.envp.as_ptr().cast::<*mut c_char>(),
        )
    };
    if rc != 0 {
        return Err(OsError::from_darwin(rc));
    }

    u32::try_from(pid).map_err(|_| OsError::protocol())
}

#[cfg(not(target_os = "ios"))]
#[allow(unsafe_code)]
pub(crate) fn waitpid_child(pid: u32, nohang: bool) -> Result<Option<ChildExitStatus>, OsError> {
    let pid_i32 = c_int::try_from(pid).map_err(|_| OsError::invalid_input())?;
    if pid_i32 <= 0 {
        return Err(OsError::invalid_input());
    }

    let flags = if nohang { ffi::WNOHANG } else { 0 };
    loop {
        let mut status: c_int = 0;
        // SAFETY: `pid_i32` is a positive owned child PID; `status` is a writable stack slot.
        let ret = unsafe { ffi::waitpid(pid_i32, &raw mut status, flags) };
        if ret < 0 {
            let err = last_os_error();
            if !nohang && err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if ret == 0 {
            return Ok(None);
        }

        return Ok(Some(decode_darwin_wait_status(status)));
    }
}

#[cfg(not(target_os = "ios"))]
#[must_use]
#[inline]
pub(crate) const fn signal_to_darwin_signo(signal: Signal) -> i32 {
    signal.to_darwin_signo()
}

#[cfg(not(target_os = "ios"))]
#[must_use]
#[inline]
pub(crate) const fn signal_from_darwin_signo(signo: i32) -> Option<Signal> {
    Signal::from_darwin_signo(signo)
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[allow(unsafe_code)]
mod signal_refcount {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::{OsError, Signal, ffi, last_os_error};

    const MAX_DARWIN_SIGNO: usize = 32;

    #[derive(Clone, Copy)]
    struct Entry {
        refs: u32,
        saved: ffi::SigAction,
    }

    impl Entry {
        const EMPTY: Self = Self {
            refs: 0,
            saved: ffi::SigAction {
                sa_handler: ffi::SIG_DFL,
                sa_mask: 0,
                sa_flags: 0,
            },
        };
    }

    struct Table {
        lock: AtomicBool,
        entries: UnsafeCell<[Entry; MAX_DARWIN_SIGNO]>,
    }

    // SAFETY: All reads and writes to `entries` are serialized by `self.lock`.
    unsafe impl Sync for Table {}

    static TABLE: Table = Table {
        lock: AtomicBool::new(false),
        entries: UnsafeCell::new([Entry::EMPTY; MAX_DARWIN_SIGNO]),
    };

    fn with_table<R>(f: impl FnOnce(&mut [Entry; MAX_DARWIN_SIGNO]) -> R) -> R {
        while TABLE
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: Exclusive access guaranteed by `TABLE.lock`.
        let entries = unsafe { &mut *TABLE.entries.get() };
        let res = f(entries);
        TABLE.lock.store(false, Ordering::Release);
        res
    }

    pub(super) fn acquire(signal: Signal) -> Result<(), OsError> {
        let signo = signal.to_darwin_signo();
        let idx = usize::try_from(signo).map_err(|_| OsError::invalid_input())?;
        if idx == 0 || idx >= MAX_DARWIN_SIGNO {
            return Err(OsError::invalid_input());
        }

        with_table(|entries| {
            let Some(entry) = entries.get_mut(idx) else {
                return Err(OsError::invalid_input());
            };
            if entry.refs == 0 {
                let act = ffi::SigAction {
                    sa_handler: ffi::SIG_IGN,
                    sa_mask: 0,
                    sa_flags: 0,
                };
                let mut old = ffi::SigAction {
                    sa_handler: ffi::SIG_DFL,
                    sa_mask: 0,
                    sa_flags: 0,
                };
                // SAFETY: `act` and `old` are valid `struct sigaction` values on Darwin.
                let rc = unsafe { ffi::sigaction(signo, &raw const act, &raw mut old) };
                if rc != 0 {
                    return Err(last_os_error());
                }
                entry.saved = old;
                entry.refs = 1;
            } else {
                entry.refs = entry.refs.saturating_add(1);
            }
            Ok(())
        })
    }

    pub(super) fn release(signal: Signal) -> Result<(), OsError> {
        let signo = signal.to_darwin_signo();
        let idx = usize::try_from(signo).map_err(|_| OsError::invalid_input())?;
        if idx == 0 || idx >= MAX_DARWIN_SIGNO {
            return Err(OsError::invalid_input());
        }

        with_table(|entries| {
            let Some(entry) = entries.get_mut(idx) else {
                return Err(OsError::invalid_input());
            };
            if entry.refs == 0 {
                return Ok(());
            }
            entry.refs -= 1;
            if entry.refs == 0 {
                let saved = entry.saved;
                // SAFETY: Restores the exact `struct sigaction` (`sa_handler`, `sa_mask`, `sa_flags`)
                // captured when the first watcher installed `SIG_IGN`.
                let rc = unsafe { ffi::sigaction(signo, &raw const saved, core::ptr::null_mut()) };
                if rc != 0 {
                    return Err(last_os_error());
                }
            }
            Ok(())
        })
    }
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub(crate) fn acquire_signal_ignore(signal: Signal) -> Result<(), OsError> {
    signal_refcount::acquire(signal)
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub(crate) fn release_signal_ignore(signal: Signal) -> Result<(), OsError> {
    signal_refcount::release(signal)
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub(crate) fn set_signal_ignore(signal: Signal) -> Result<usize, OsError> {
    let act = ffi::SigAction {
        sa_handler: ffi::SIG_IGN,
        sa_mask: 0,
        sa_flags: 0,
    };
    let mut old = ffi::SigAction {
        sa_handler: ffi::SIG_DFL,
        sa_mask: 0,
        sa_flags: 0,
    };
    // SAFETY: `act` and `old` are valid `struct sigaction` values on Darwin.
    let rc = unsafe { ffi::sigaction(signal.to_darwin_signo(), &raw const act, &raw mut old) };
    if rc != 0 {
        return Err(last_os_error());
    }

    Ok(old.sa_handler)
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub(crate) fn restore_signal_handler(signal: Signal, prev_handler: usize) -> Result<(), OsError> {
    let act = ffi::SigAction {
        sa_handler: prev_handler,
        sa_mask: 0,
        sa_flags: 0,
    };
    // SAFETY: `act` restores a previously captured `sa_handler` value.
    let rc = unsafe {
        ffi::sigaction(
            signal.to_darwin_signo(),
            &raw const act,
            core::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(last_os_error());
    }

    Ok(())
}

/// Maximum IP addresses captured from a single Apple `DNSServiceGetAddrInfo` lookup.
pub const MAX_SYSTEM_DNS_ADDRS: usize = 16;

/// Single IP address returned by [`SystemDnsQuery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemDnsAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// Caller-pinned result buffer populated by [`SystemDnsQuery::process_result`].
#[derive(Debug, Clone, Copy)]
pub struct SystemDnsResult {
    pub addrs: [Option<SystemDnsAddr>; MAX_SYSTEM_DNS_ADDRS],
    pub count: usize,
    pub min_ttl: u32,
    pub done: bool,
    pub saw_no_such_record: bool,
    pub timed_out: bool,
    pub error_code: i32,
}

impl SystemDnsResult {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            addrs: [None; MAX_SYSTEM_DNS_ADDRS],
            count: 0,
            min_ttl: u32::MAX,
            done: false,
            saw_no_such_record: false,
            timed_out: false,
            error_code: 0,
        }
    }
}

impl Default for SystemDnsResult {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dns_getaddrinfo_reply(
    _sd_ref: ffi::DnsServiceRef,
    flags: u32,
    _interface_index: u32,
    error_code: i32,
    _hostname: *const c_char,
    address: *const c_void,
    ttl: u32,
    context: *mut c_void,
) {
    if context.is_null() {
        return;
    }

    // SAFETY: `context` was passed by `SystemDnsQuery::start` and points to a live, exclusively
    // borrowed `SystemDnsResult` for the duration of `DNSServiceProcessResult`.
    let out = unsafe { &mut *context.cast::<SystemDnsResult>() };

    if error_code == ffi::DNS_SERVICE_ERR_NO_ERROR {
        if (flags & ffi::DNS_SERVICE_FLAGS_ADD) != 0 && !address.is_null() {
            // SAFETY: Apple `DNSServiceGetAddrInfo` passes a valid `struct sockaddr` with
            // `sa_len` at offset 0 and `sa_family` at offset 1.
            let hdr = unsafe { core::slice::from_raw_parts(address.cast::<u8>(), 2) };
            let sa_len = usize::from(hdr.first().copied().unwrap_or(0));
            let sa_family = c_int::from(hdr.get(1).copied().unwrap_or(0));
            let parsed = if sa_family == ffi::AF_INET && sa_len >= 16 {
                // SAFETY: `sa_len >= 16` guarantees bytes `0..16` are readable.
                let raw = unsafe { core::slice::from_raw_parts(address.cast::<u8>(), 16) };
                raw.get(4..8)
                    .and_then(|s| <[u8; 4]>::try_from(s).ok())
                    .map(SystemDnsAddr::V4)
            } else if sa_family == ffi::AF_INET6 && sa_len >= 28 {
                // SAFETY: `sa_len >= 28` guarantees bytes `0..28` are readable.
                let raw = unsafe { core::slice::from_raw_parts(address.cast::<u8>(), 28) };
                raw.get(8..24)
                    .and_then(|s| <[u8; 16]>::try_from(s).ok())
                    .map(SystemDnsAddr::V6)
            } else {
                None
            };

            if let Some(addr) = parsed {
                let dup = out
                    .addrs
                    .get(..out.count)
                    .is_some_and(|s| s.contains(&Some(addr)));
                if !dup && let Some(slot) = out.addrs.get_mut(out.count) {
                    *slot = Some(addr);
                    out.count += 1;
                }
                out.min_ttl = out.min_ttl.min(ttl);
            }
        }
    } else if error_code == ffi::DNS_SERVICE_ERR_NO_SUCH_RECORD {
        out.saw_no_such_record = true;
    } else if error_code == ffi::DNS_SERVICE_ERR_TIMEOUT {
        out.timed_out = true;
    } else if out.error_code == 0 {
        out.error_code = error_code;
    }

    if (flags & ffi::DNS_SERVICE_FLAGS_MORE_COMING) == 0 {
        out.done = true;
    }
}

/// Safe RAII handle to an in-flight Apple `DNSServiceGetAddrInfo` query.
///
/// Guarantees `DNSServiceRefDeallocate` runs on completion, timeout, or future drop, and statically
/// pins the caller's [`SystemDnsResult`] via lifetime `'s` so the FFI callback context can never
/// dangle.
pub struct SystemDnsQuery<'s> {
    sd_ref: NonNull<c_void>,
    sock_fd: Fd,
    result_ptr: *mut SystemDnsResult,
    _borrow: PhantomData<&'s mut SystemDnsResult>,
}

impl core::fmt::Debug for SystemDnsQuery<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SystemDnsQuery")
            .field("sock_fd", &self.sock_fd)
            .finish_non_exhaustive()
    }
}

impl Drop for SystemDnsQuery<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.sd_ref` is an owned `DNSServiceRef` returned by `DNSServiceGetAddrInfo`;
        // deallocating closes its `mDNSResponder` socket and cancels the query before `'s` ends.
        unsafe {
            ffi::DNSServiceRefDeallocate(self.sd_ref.as_ptr());
        }
    }
}

impl<'s> SystemDnsQuery<'s> {
    /// Starts an asynchronous `DNSServiceGetAddrInfo` query for `hostname`, writing results into
    /// `result` when [`Self::process_result`] is driven upon socket readiness.
    #[allow(unsafe_code)]
    pub fn start(
        hostname: &CStr,
        want_v4: bool,
        want_v6: bool,
        result: &'s mut SystemDnsResult,
    ) -> Result<Self, OsError> {
        let mut protocol = 0u32;
        if want_v4 {
            protocol |= ffi::DNS_SERVICE_PROTOCOL_IPV4;
        }
        if want_v6 {
            protocol |= ffi::DNS_SERVICE_PROTOCOL_IPV6;
        }
        if protocol == 0 {
            return Err(OsError::invalid_input());
        }

        *result = SystemDnsResult::new();
        let result_ptr: *mut SystemDnsResult = result;
        let mut sd_raw: ffi::DnsServiceRef = core::ptr::null_mut();

        // SAFETY: `hostname` is NUL-terminated; `result_ptr` remains valid and exclusively
        // borrowed for `'s` until `Self::drop` calls `DNSServiceRefDeallocate`.
        let err = unsafe {
            ffi::DNSServiceGetAddrInfo(
                &raw mut sd_raw,
                ffi::DNS_SERVICE_FLAGS_TIMEOUT,
                0,
                protocol,
                hostname.as_ptr(),
                dns_getaddrinfo_reply,
                result_ptr.cast::<c_void>(),
            )
        };
        if err != ffi::DNS_SERVICE_ERR_NO_ERROR {
            return Err(OsError::from_carbyne(ErrorKind::Io));
        }

        let Some(sd_ref) = NonNull::new(sd_raw) else {
            return Err(OsError::from_carbyne(ErrorKind::Io));
        };

        // SAFETY: `sd_ref` is a live `DNSServiceRef`.
        let raw_fd = unsafe { ffi::DNSServiceRefSockFD(sd_ref.as_ptr()) };
        if raw_fd < 0 {
            // SAFETY: Release `sd_ref` on socket acquisition failure.
            unsafe {
                ffi::DNSServiceRefDeallocate(sd_ref.as_ptr());
            }
            return Err(OsError::bad_handle());
        }

        Ok(Self {
            sd_ref,
            sock_fd: Fd::from_raw_inner(raw_fd),
            result_ptr,
            _borrow: PhantomData,
        })
    }

    /// Returns the `mDNSResponder` Unix-domain socket fd to poll for `READABLE` on `KqueueReactor`.
    #[must_use]
    #[inline]
    pub const fn sock_fd(&self) -> Fd {
        self.sock_fd
    }

    /// Reads and dispatches one ready message from `mDNSResponder`, invoking the internal callback.
    #[allow(unsafe_code)]
    pub fn process_result(&mut self) -> Result<SystemDnsResult, OsError> {
        // SAFETY: `self.sd_ref` is live and `self.result_ptr` is uniquely borrowed by `self`.
        let err = unsafe { ffi::DNSServiceProcessResult(self.sd_ref.as_ptr()) };
        if err != ffi::DNS_SERVICE_ERR_NO_ERROR {
            return Err(OsError::from_carbyne(ErrorKind::Io));
        }

        // SAFETY: `self.result_ptr` is valid and initialized; no active callback runs now.
        Ok(unsafe { *self.result_ptr })
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
fn sysctl_flag(name: &CStr) -> bool {
    let mut val: c_int = 0;
    let mut len = size_of::<c_int>();
    // SAFETY: `name` is a NUL-terminated C string; `val` and `len` are valid writable stack locals.
    let ret = unsafe {
        ffi::sysctlbyname(
            name.as_ptr(),
            (&raw mut val).cast(),
            &raw mut len,
            core::ptr::null(),
            0,
        )
    };

    ret == 0 && len == size_of::<c_int>() && val != 0
}

#[cfg(target_arch = "aarch64")]
pub(crate) const fn abi_probe_entries() -> &'static [(&'static str, i64)] {
    ffi::abi_probe_entries()
}

pub(crate) fn detect_arm64_cpu_features() -> CpuFeatures {
    let mut bits = CpuFeatures::ARM_NEON.bits();

    if sysctl_flag(c"hw.optional.arm.FEAT_AES") {
        bits |= CpuFeatures::ARM_AES.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_PMULL") {
        bits |= CpuFeatures::ARM_PMULL.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA1") {
        bits |= CpuFeatures::ARM_SHA1.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA256") {
        bits |= CpuFeatures::ARM_SHA2.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_CRC32") || sysctl_flag(c"hw.optional.armv8_crc32") {
        bits |= CpuFeatures::ARM_CRC32.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_LSE") || sysctl_flag(c"hw.optional.armv8_1_atomics") {
        bits |= CpuFeatures::ARM_ATOMICS.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA3") || sysctl_flag(c"hw.optional.armv8_2_sha3") {
        bits |= CpuFeatures::ARM_SHA3.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA512") || sysctl_flag(c"hw.optional.armv8_2_sha512") {
        bits |= CpuFeatures::ARM_SHA512.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_BTI") {
        bits |= CpuFeatures::ARM_BTI.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_DIT") {
        bits |= CpuFeatures::ARM_DIT.bits();
    }

    CpuFeatures::from_bits(bits)
}
