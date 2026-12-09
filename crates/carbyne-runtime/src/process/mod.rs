#![forbid(unsafe_code)]
#![allow(clippy::future_not_send)]

//! Capability-oriented child process management (`clone3(CLONE_PIDFD)` + `execveat` + async
//! `PidFd` completion wait) and typed unidirectional stdio pipes.
//!
//! Eliminates global `SIGCHLD` handler races and PID-recycling hazards: every spawned child is
//! owned by a move-only [`ChildProcess`] wrapping a kernel `PidFd` (or deterministic `SimEngine`
//! virtual process descriptor), signaled via `pidfd_send_signal(2)`, and awaited asynchronously on
//! the shard completion ring via `IORING_OP_POLL_ADD` + `waitid(P_PIDFD)`.

use core::fmt;

use crate::ShardCtx;
use crate::signal::Signal;
#[cfg(not(target_os = "linux"))]
use carbyne_alloc::AllocError;
#[cfg(target_os = "linux")]
use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_io::{DirCap, FileCap, IoBuf, POLLIN, RawIoHandle, SendAllError};
#[cfg(target_os = "linux")]
use carbyne_path::DirFd;
#[cfg(target_os = "linux")]
use carbyne_sys::sys::clone::ChildExitStatus;
use carbyne_sys::sys::clone::SigSet;
use carbyne_sys::{Errno, Fd, ProcessArgs};
use carbyne_time::Deadline;

#[cfg(target_os = "linux")]
const AT_EMPTY_PATH: u32 = 0x1000;
const VIRT_STATUS_SIGNALED_BIT: u32 = 1 << 29;

#[cfg(target_os = "linux")]
type ChildStdioTriplet = (Option<Fd>, Option<Fd>, Option<Fd>);

/// Encodes an [`ExitStatus`] into a non-negative 31-bit virtual `PollAdd` CQE result for `SimEngine`.
#[must_use]
#[inline]
#[allow(clippy::cast_sign_loss)]
#[doc(hidden)]
pub const fn encode_virtual_exit_status(status: ExitStatus) -> u32 {
    match status {
        ExitStatus::Exited(code) => (code as u32) & 0x0FFF_FFFF,
        ExitStatus::Signaled(sig) => VIRT_STATUS_SIGNALED_BIT | (sig.as_u32() & 0xFF),
    }
}

/// Decodes an [`ExitStatus`] from a virtual `PollAdd` CQE result produced by [`encode_virtual_exit_status`].
#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub(crate) const fn decode_virtual_exit_status(packed: u32) -> ExitStatus {
    if (packed & VIRT_STATUS_SIGNALED_BIT) != 0 {
        let raw_sig = (packed & 0xFF) as u8;
        if let Some(sig) = Signal::from_raw(raw_sig) {
            ExitStatus::Signaled(sig)
        } else {
            ExitStatus::Signaled(Signal::SIGTERM)
        }
    } else {
        // Sign-extend 28-bit exit status (`-134_217_728 ..= 134_217_727`, covering all POSIX codes).
        let raw28 = packed & 0x0FFF_FFFF;
        let signed = if (raw28 & 0x0800_0000) != 0 {
            (raw28 | 0xF000_0000) as i32
        } else {
            raw28 as i32
        };

        ExitStatus::Exited(signed)
    }
}

/// Move-only readable end of an `O_CLOEXEC` unidirectional pipe (or `SimEngine` virtual pipe).
#[derive(Debug)]
pub struct PipeReadCap {
    handle: RawIoHandle,
}

impl Drop for PipeReadCap {
    fn drop(&mut self) {
        if let RawIoHandle::OsFd(fd) = self.handle
            && fd.as_raw() >= 0
        {
            let _ = carbyne_sys::sys::close_fd(fd);
        }
    }
}

impl PipeReadCap {
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle) -> Self {
        Self { handle }
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    pub const fn into_raw(self) -> RawIoHandle {
        let h = self.handle;
        core::mem::forget(self);
        h
    }

    /// Asynchronously closes this pipe handle on `ctx`'s completion ring (releasing both OS fds
    /// and `SimEngine` virtual pipe slots).
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), Errno> {
        ctx.close_raw(self.into_raw(), None).await
    }

    /// Reads `1..=buf.capacity()` bytes from this pipe (`Ok(0)` at `EOF` when all writers close).
    pub async fn read_some<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, Errno>, IoBuf<'a>) {
        let cap = buf.capacity();
        ctx.read_stream(self.handle, buf, cap, deadline).await
    }

    /// Reads until `EOF` (`0` bytes) into `dst`, returning total bytes appended before `EOF`.
    pub async fn read_until_eof<'a>(
        &self,
        ctx: ShardCtx<'a>,
        mut scratch_buf: IoBuf<'a>,
        dst: &mut ByteBuf<'_>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, Errno>, IoBuf<'a>) {
        let mut total = 0usize;
        loop {
            let (res, returned) = self.read_some(ctx, scratch_buf, deadline).await;
            scratch_buf = returned;
            match res {
                Ok(0) => return (Ok(total), scratch_buf),
                Ok(n) => {
                    let Some(chunk) = scratch_buf.as_slice().get(..n) else {
                        return (Err(Errno::EPROTO), scratch_buf);
                    };

                    if dst.put_slice(chunk).is_err() {
                        return (Err(Errno::ENOSPC), scratch_buf);
                    }

                    total = total.saturating_add(n);
                }
                Err(err) => return (Err(err), scratch_buf),
            }
        }
    }
}

/// Move-only writable end of an `O_CLOEXEC` unidirectional pipe (or `SimEngine` virtual pipe).
#[derive(Debug)]
pub struct PipeWriteCap {
    handle: RawIoHandle,
}

impl Drop for PipeWriteCap {
    fn drop(&mut self) {
        if let RawIoHandle::OsFd(fd) = self.handle
            && fd.as_raw() >= 0
        {
            let _ = carbyne_sys::sys::close_fd(fd);
        }
    }
}

impl PipeWriteCap {
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle) -> Self {
        Self { handle }
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    pub const fn into_raw(self) -> RawIoHandle {
        let h = self.handle;
        core::mem::forget(self);
        h
    }

    /// Writes all `buf.len()` bytes into this pipe across any partial writes.
    pub async fn write_all<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), SendAllError>, IoBuf<'a>) {
        ctx.write_stream_all(self.handle, buf, deadline).await
    }

    /// Asynchronously closes this pipe writer on `ctx`'s completion ring, delivering `EOF` to the
    /// peer reader on both `LinuxUring` and `SimEngine`.
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), Errno> {
        ctx.close_raw(self.into_raw(), None).await
    }
}

/// Creates a connected `(PipeReadCap, PipeWriteCap)` `O_CLOEXEC` pipe pair.
#[cfg(target_os = "linux")]
pub fn pipe_pair() -> Result<(PipeReadCap, PipeWriteCap), Errno> {
    let (r, w) = carbyne_sys::sys::pipe_cloexec()?;
    Ok((
        PipeReadCap::from_raw(RawIoHandle::OsFd(r)),
        PipeWriteCap::from_raw(RawIoHandle::OsFd(w)),
    ))
}

/// Child standard-stream (`stdin`/`stdout`/`stderr`) wiring policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioSpec {
    /// Inherit the parent process's corresponding descriptor (`0`, `1`, or `2`).
    Inherit,

    /// Redirect the stream to `/dev/null`.
    Null,

    /// Allocate a fresh pipe and return the parent-side [`PipeWriteCap`] / [`PipeReadCap`] in [`SpawnedChild`].
    Piped,

    /// Duplicate an explicit OS descriptor onto the child's stream.
    Fd(Fd),
}

/// Capability-oriented executable target for [`ProcessCommand`].
#[derive(Debug, Clone, Copy)]
pub enum ExecutableSpec<'a> {
    /// Execute an open [`FileCap`] directly via `execveat(fd, "", ..., AT_EMPTY_PATH)`.
    File(&'a FileCap),

    /// Execute `path` relative to `dir` via `execveat(dir_fd, path, ..., 0)`.
    AtDir { dir: &'a DirCap, path: &'a [u8] },

    /// Execute `path` relative to `AT_FDCWD` (or absolute path) via `execveat(AT_FDCWD, path, ..., 0)`.
    Path(&'a [u8]),
}

/// Terminal exit status of a [`ChildProcess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitStatus {
    /// Child terminated via `_exit(code)` / `exit_group(code)`.
    Exited(i32),

    /// Child was killed by uncaught signal `sig`.
    Signaled(Signal),
}

impl ExitStatus {
    #[must_use]
    #[inline]
    pub const fn success(self) -> bool {
        matches!(self, Self::Exited(0))
    }

    #[must_use]
    #[inline]
    pub const fn code(self) -> Option<i32> {
        match self {
            Self::Exited(c) => Some(c),
            Self::Signaled(_) => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn signal(self) -> Option<Signal> {
        match self {
            Self::Exited(_) => None,
            Self::Signaled(s) => Some(s),
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    const fn from_sys(raw: ChildExitStatus) -> Self {
        match raw {
            ChildExitStatus::Exited(c) => Self::Exited(c),
            ChildExitStatus::Signaled(s) => {
                let raw_u8 = if s >= 1 && s <= 64 { s as u8 } else { 15 };
                match Signal::from_raw(raw_u8) {
                    Some(sig) => Self::Signaled(sig),
                    None => Self::Signaled(Signal::SIGTERM),
                }
            }
        }
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exited({code})"),
            Self::Signaled(sig) => write!(f, "signaled({sig})"),
        }
    }
}

/// Error returned when preparing or spawning a [`ProcessCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnError {
    /// Temporary `Arena` / `Scratch` lacked space to stage NUL-terminated `argv`/`envp` tables.
    ScratchExhausted(AllocError),

    /// An `argv`, `envp`, or executable path byte slice contained an interior `0x00` byte.
    InteriorNul,

    /// OS syscall (`pipe2`, `clone3`, `dup3`, `fchdir`, or `execveat`) failed with `Errno`.
    Os(Errno),
}

impl From<AllocError> for SpawnError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::ScratchExhausted(err)
    }
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScratchExhausted(e) => write!(f, "process spawn scratch exhausted: {e}"),
            Self::InteriorNul => f.write_str("process spawn argument contains interior NUL byte"),
            Self::Os(e) => write!(f, "process spawn syscall failed: {e}"),
        }
    }
}

impl core::error::Error for SpawnError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ScratchExhausted(e) => Some(e),
            Self::Os(e) => Some(e),
            Self::InteriorNul => None,
        }
    }
}

impl From<Errno> for SpawnError {
    #[inline]
    fn from(err: Errno) -> Self {
        Self::Os(err)
    }
}

/// Explicit zero-heap child process configuration (`carbyne::process::ProcessCommand`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
pub struct ProcessCommand<'a> {
    executable: ExecutableSpec<'a>,
    argv: &'a [&'a [u8]],
    envp: &'a [&'a [u8]],
    inherit_from: Option<ProcessArgs>,
    stdin: StdioSpec,
    stdout: StdioSpec,
    stderr: StdioSpec,
    current_dir: Option<&'a DirCap>,
    child_sigmask: SigSet,
    kill_on_parent_death: Option<Signal>,
}

impl<'a> ProcessCommand<'a> {
    /// Starts configuring a child process for `executable` with explicit `argv` (`argv[0]` included;
    /// if `argv` is empty, a default `argv = ["proc"]` is synthesized).
    #[must_use]
    pub const fn new(executable: ExecutableSpec<'a>, argv: &'a [&'a [u8]]) -> Self {
        Self {
            executable,
            argv,
            envp: &[],
            inherit_from: None,
            stdin: StdioSpec::Inherit,
            stdout: StdioSpec::Inherit,
            stderr: StdioSpec::Inherit,
            current_dir: None,
            child_sigmask: SigSet::empty(),
            kill_on_parent_death: None,
        }
    }

    /// Sets explicit `"KEY=VALUE"` environment entries. When combined with
    /// [`Self::inherit_env_from`], keys in `envp` override matching inherited keys.
    #[must_use]
    #[inline]
    pub const fn with_env(mut self, envp: &'a [&'a [u8]]) -> Self {
        self.envp = envp;
        self
    }

    /// Explicitly inherits the parent's startup environment from `args`.
    #[must_use]
    #[inline]
    pub const fn inherit_env_from(mut self, args: ProcessArgs) -> Self {
        self.inherit_from = Some(args);
        self
    }

    #[must_use]
    #[inline]
    pub const fn stdin(mut self, spec: StdioSpec) -> Self {
        self.stdin = spec;
        self
    }

    #[must_use]
    #[inline]
    pub const fn stdout(mut self, spec: StdioSpec) -> Self {
        self.stdout = spec;
        self
    }

    #[must_use]
    #[inline]
    pub const fn stderr(mut self, spec: StdioSpec) -> Self {
        self.stderr = spec;
        self
    }

    #[must_use]
    #[inline]
    pub const fn current_dir(mut self, dir: &'a DirCap) -> Self {
        self.current_dir = Some(dir);
        self
    }

    /// Overrides the signal mask installed in the child before `execveat` (defaults to
    /// [`SigSet::empty`] so masked reactor signals do not leak into child processes).
    #[must_use]
    #[inline]
    pub const fn child_sigmask(mut self, mask: SigSet) -> Self {
        self.child_sigmask = mask;
        self
    }

    /// Configures `prctl(PR_SET_PDEATHSIG, sig)` with parent-exit race protection so the kernel
    /// automatically delivers `sig` to the child if the spawning parent thread exits.
    #[must_use]
    #[inline]
    pub const fn kill_on_parent_death(mut self, sig: Signal) -> Self {
        self.kill_on_parent_death = Some(sig);
        self
    }

    /// Spawns the child process using `scratch` to stage NUL-terminated `argv`/`envp` pointer
    /// arrays, waiting synchronously on the 2-byte `O_CLOEXEC` exec-status pipe so any `execveat`
    /// failure (`ENOENT`, `EACCES`, `ENOEXEC`, etc.) is returned directly as `Err(SpawnError::Os(errno))`.
    #[cfg(target_os = "linux")]
    pub fn spawn_in(&self, scratch: &mut Arena<'_>) -> Result<SpawnedChild, SpawnError> {
        let (mut pending, err_rx) = self.launch_with_status_pipe(scratch)?;
        let mut code_buf = [0u8; 2];
        let mut got = 0usize;

        while got < 2 {
            let Some(dst) = code_buf.get_mut(got..) else {
                break;
            };

            match carbyne_sys::sys::read_fd(err_rx, dst) {
                Ok(0) => break,
                Ok(n) => got = got.saturating_add(n),
                Err(Errno::EINTR) => {}
                Err(err) => {
                    let _ = carbyne_sys::sys::close_fd(err_rx);
                    let _ = pending.child.send_signal(Signal::SIGKILL);
                    let _ = pending.child.reap_after_exec_failure_sync();
                    return Err(SpawnError::Os(err));
                }
            }
        }

        let _ = carbyne_sys::sys::close_fd(err_rx);
        if got >= 2 {
            let raw_err = u16::from_le_bytes(code_buf);
            let _ = pending.child.reap_after_exec_failure_sync();
            return Err(SpawnError::Os(Errno::from_raw(raw_err)));
        }

        Ok(pending)
    }

    /// Spawns the child process and reads the 2-byte `O_CLOEXEC` `execveat` status pipe
    /// asynchronously via `ctx` (`io_uring`), never blocking the shard reactor thread.
    /// Dropping the returned future before completion closes the status pipe, sends `SIGKILL`,
    /// and reaps the child process.
    #[cfg(target_os = "linux")]
    pub fn spawn_async_in<'b>(
        &self,
        ctx: ShardCtx<'b>,
        scratch: &mut Arena<'_>,
        buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = (Result<SpawnedChild, SpawnError>, IoBuf<'b>)> + use<'b> {
        struct PendingSpawnGuard {
            pending: Option<SpawnedChild>,
            err_rx: Option<Fd>,
        }

        impl Drop for PendingSpawnGuard {
            fn drop(&mut self) {
                if let Some(rx) = self.err_rx.take()
                    && rx.as_raw() >= 0
                {
                    let _ = carbyne_sys::sys::close_fd(rx);
                }

                if let Some(mut p) = self.pending.take() {
                    let _ = p.child.send_signal(Signal::SIGKILL);
                    let _ = p.child.reap_after_exec_failure_sync();
                }
            }
        }

        let launch_res = if buf.capacity() < 2 {
            Err(SpawnError::Os(Errno::EINVAL))
        } else {
            self.launch_with_status_pipe(scratch)
                .map(|(pending, err_rx)| PendingSpawnGuard {
                    pending: Some(pending),
                    err_rx: Some(err_rx),
                })
        };

        async move {
            let mut guard = match launch_res {
                Ok(g) => g,
                Err(err) => return (Err(err), buf),
            };

            let Some(rx_fd) = guard.err_rx else {
                return (Err(SpawnError::Os(Errno::EBADF)), buf);
            };

            let (read_res, out_buf) = ctx
                .read_stream(RawIoHandle::OsFd(rx_fd), buf, 2, deadline)
                .await;
            if let Some(rx) = guard.err_rx.take()
                && rx.as_raw() >= 0
            {
                let _ = carbyne_sys::sys::close_fd(rx);
            }

            let Some(mut pending) = guard.pending.take() else {
                return (Err(SpawnError::Os(Errno::EBADF)), out_buf);
            };

            match read_res {
                Ok(0) => (Ok(pending), out_buf),
                Ok(n) if n >= 2 => {
                    let b = out_buf.as_slice();
                    let raw_err = u16::from_le_bytes([
                        b.first().copied().unwrap_or(22),
                        b.get(1).copied().unwrap_or(0),
                    ]);

                    let _ = pending.child.wait(ctx, None).await;
                    (Err(SpawnError::Os(Errno::from_raw(raw_err))), out_buf)
                }
                Ok(_) => {
                    let _ = pending.child.send_signal(Signal::SIGKILL);
                    let _ = pending.child.wait(ctx, None).await;
                    (Err(SpawnError::Os(Errno::EPROTO)), out_buf)
                }
                Err(err) => {
                    let _ = pending.child.send_signal(Signal::SIGKILL);
                    let _ = pending.child.wait(ctx, None).await;
                    (Err(SpawnError::Os(err)), out_buf)
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_lines)]
    fn launch_with_status_pipe(
        &self,
        scratch: &mut Arena<'_>,
    ) -> Result<(SpawnedChild, Fd), SpawnError> {
        let (exec_dfd, exec_path, exec_flags): (i32, &core::ffi::CStr, u32) = match self.executable
        {
            ExecutableSpec::File(fcap) => {
                let RawIoHandle::OsFd(fd) = fcap.raw_handle() else {
                    return Err(SpawnError::Os(Errno::EBADF));
                };

                (fd.as_raw(), c"", AT_EMPTY_PATH)
            }
            ExecutableSpec::AtDir { dir, path } => {
                let RawIoHandle::OsFd(dfd) = dir.raw_handle() else {
                    return Err(SpawnError::Os(Errno::EBADF));
                };

                let c_path = stage_cstr_in(scratch, path)?;
                (dfd.as_raw(), c_path, 0)
            }
            ExecutableSpec::Path(path) => {
                let c_path = stage_cstr_in(scratch, path)?;
                (DirFd::AT_FDCWD.as_raw(), c_path, 0)
            }
        };

        let cwd_fd = match self.current_dir {
            Some(d) => match d.raw_handle() {
                RawIoHandle::OsFd(fd) => Some(fd),
                _ => return Err(SpawnError::Os(Errno::EBADF)),
            },
            None => None,
        };

        let default_argv: &[&[u8]] = &[b"proc"];
        let use_argv = if self.argv.is_empty() {
            default_argv
        } else {
            self.argv
        };

        let argv_ptrs = stage_cstr_table_in(scratch, use_argv)?;

        let envp_ptrs: &[carbyne_sys::sys::CStrPtr<'_>] = if let Some(p_args) = self.inherit_from {
            let env_count = p_args.envs().len().saturating_add(self.envp.len());
            let extra_ptrs = if self.envp.is_empty() {
                &[][..]
            } else {
                let ep = stage_cstr_table_in(scratch, self.envp)?;
                ep.get(..ep.len().saturating_sub(1)).unwrap_or(&[])
            };

            let ptrs = scratch.alloc_with(env_count + 1, |_| carbyne_sys::sys::CStrPtr::NULL)?;
            let mut idx = 0usize;
            for entry in p_args.envs() {
                let entry_bytes = entry.as_bytes();
                let entry_key = entry_bytes
                    .split(|&b| b == b'=')
                    .next()
                    .unwrap_or(entry_bytes);
                let overridden = self.envp.iter().any(|&ov| {
                    let ov_key = ov.split(|&b| b == b'=').next().unwrap_or(ov);
                    ov_key == entry_key
                });

                if overridden {
                    continue;
                }

                let c = stage_cstr_in(scratch, entry_bytes)?;
                if let Some(slot) = ptrs.get_mut(idx) {
                    *slot = carbyne_sys::sys::CStrPtr::from_cstr(c);
                    idx += 1;
                }
            }

            for &ep in extra_ptrs {
                if let Some(slot) = ptrs.get_mut(idx) {
                    *slot = ep;
                    idx += 1;
                }
            }

            if let Some(term) = ptrs.get_mut(idx) {
                *term = carbyne_sys::sys::CStrPtr::NULL;
            }

            ptrs.get(..=idx).unwrap_or(&[])
        } else {
            stage_cstr_table_in(scratch, self.envp)?
        };

        let mut dev_null_fd: Option<Fd> = None;
        let mut parent_stdin: Option<PipeWriteCap> = None;
        let mut child_stdin_pipe: Option<PipeReadCap> = None;
        let mut parent_stdout: Option<PipeReadCap> = None;
        let mut child_stdout_pipe: Option<PipeWriteCap> = None;
        let mut parent_stderr: Option<PipeReadCap> = None;
        let mut child_stderr_pipe: Option<PipeWriteCap> = None;

        let setup_res = (|| -> Result<ChildStdioTriplet, Errno> {
            let need_null = matches!(self.stdin, StdioSpec::Null)
                || matches!(self.stdout, StdioSpec::Null)
                || matches!(self.stderr, StdioSpec::Null);
            if need_null {
                dev_null_fd = Some(carbyne_sys::sys::open_dev_null_rdwr()?);
            }

            let in_fd = match self.stdin {
                StdioSpec::Inherit => None,
                StdioSpec::Null => dev_null_fd,
                StdioSpec::Fd(fd) => Some(fd),
                StdioSpec::Piped => {
                    let (r, w) = pipe_pair()?;
                    let RawIoHandle::OsFd(r_fd) = r.raw_handle() else {
                        return Err(Errno::EBADF);
                    };

                    child_stdin_pipe = Some(r);
                    parent_stdin = Some(w);
                    Some(r_fd)
                }
            };

            let out_fd = match self.stdout {
                StdioSpec::Inherit => None,
                StdioSpec::Null => dev_null_fd,
                StdioSpec::Fd(fd) => Some(fd),
                StdioSpec::Piped => {
                    let (r, w) = pipe_pair()?;
                    let RawIoHandle::OsFd(w_fd) = w.raw_handle() else {
                        return Err(Errno::EBADF);
                    };

                    parent_stdout = Some(r);
                    child_stdout_pipe = Some(w);
                    Some(w_fd)
                }
            };

            let err_fd = match self.stderr {
                StdioSpec::Inherit => None,
                StdioSpec::Null => dev_null_fd,
                StdioSpec::Fd(fd) => Some(fd),
                StdioSpec::Piped => {
                    let (r, w) = pipe_pair()?;
                    let RawIoHandle::OsFd(w_fd) = w.raw_handle() else {
                        return Err(Errno::EBADF);
                    };

                    parent_stderr = Some(r);
                    child_stderr_pipe = Some(w);
                    Some(w_fd)
                }
            };

            Ok((in_fd, out_fd, err_fd))
        })();

        let (stdin_fd, stdout_fd, stderr_fd) = match setup_res {
            Ok(triple) => triple,
            Err(err) => {
                if let Some(nfd) = dev_null_fd {
                    let _ = carbyne_sys::sys::close_fd(nfd);
                }

                return Err(SpawnError::Os(err));
            }
        };

        let raw_spec = carbyne_sys::sys::RawProcessSpawnSpec {
            exec_dfd,
            exec_path,
            exec_flags,
            argv_ptrs,
            envp_ptrs,
            stdin_fd,
            stdout_fd,
            stderr_fd,
            cwd_fd,
            child_sigmask: self.child_sigmask,
            pdeathsig: self.kill_on_parent_death.map(Signal::as_u32),
        };

        let spawn_res = carbyne_sys::sys::spawn_execveat_pidfd(&raw_spec);

        // Close child-only pipe ends and `/dev/null` in the parent immediately.
        drop(child_stdin_pipe);
        drop(child_stdout_pipe);
        drop(child_stderr_pipe);
        if let Some(nfd) = dev_null_fd {
            let _ = carbyne_sys::sys::close_fd(nfd);
        }

        let (pid, pidfd, err_rx) = spawn_res?;
        Ok((
            SpawnedChild {
                child: ChildProcess {
                    pid,
                    pidfd: RawIoHandle::OsFd(pidfd),
                    reaped_status: None,
                },
                stdin: parent_stdin,
                stdout: parent_stdout,
                stderr: parent_stderr,
            },
            err_rx,
        ))
    }
}

/// Newly spawned [`ChildProcess`] together with any leased parent-side stdio pipes requested via
/// [`StdioSpec::Piped`].
#[derive(Debug)]
pub struct SpawnedChild {
    pub child: ChildProcess,
    pub stdin: Option<PipeWriteCap>,
    pub stdout: Option<PipeReadCap>,
    pub stderr: Option<PipeReadCap>,
}

/// Move-only capability handle to a live or exited child process backed by a kernel `PidFd`
/// (or `SimEngine` virtual process descriptor).
#[derive(Debug)]
pub struct ChildProcess {
    pid: u32,
    pidfd: RawIoHandle,
    reaped_status: Option<ExitStatus>,
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        if let RawIoHandle::OsFd(fd) = self.pidfd
            && fd.as_raw() >= 0
        {
            #[cfg(target_os = "linux")]
            if self.reaped_status.is_none() {
                let _ = carbyne_sys::sys::waitid_pidfd(fd, true);
            }

            let _ = carbyne_sys::sys::close_fd(fd);
        }
    }
}

impl ChildProcess {
    /// Constructs a [`ChildProcess`] from a raw `PidFd` or `SimEngine` virtual process handle.
    #[must_use]
    #[inline]
    pub const fn from_raw(pid: u32, pidfd: RawIoHandle) -> Self {
        Self {
            pid,
            pidfd,
            reaped_status: None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    #[inline]
    pub const fn raw_pidfd(&self) -> RawIoHandle {
        self.pidfd
    }

    /// Sends `sig` to this child via `pidfd_send_signal(2)`.
    #[cfg(target_os = "linux")]
    pub fn send_signal(&self, sig: Signal) -> Result<(), Errno> {
        let RawIoHandle::OsFd(fd) = self.pidfd else {
            return Err(Errno::EOPNOTSUPP);
        };

        carbyne_sys::sys::pidfd_send_signal(fd, sig.as_u32())
    }

    /// Polls non-blockingly (`waitid(P_PIDFD, ..., WNOHANG)`) whether the child has exited,
    /// caching and returning `Ok(Some(status))` once terminated.
    #[cfg(target_os = "linux")]
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, Errno> {
        if let Some(status) = self.reaped_status {
            return Ok(Some(status));
        }

        let RawIoHandle::OsFd(fd) = self.pidfd else {
            return Err(Errno::EOPNOTSUPP);
        };

        if let Some(sys_st) = carbyne_sys::sys::waitid_pidfd(fd, true)? {
            let status = ExitStatus::from_sys(sys_st);
            self.reaped_status = Some(status);
            Ok(Some(status))
        } else {
            Ok(None)
        }
    }

    /// Asynchronously awaits child termination on `ctx`'s completion ring (`IORING_OP_POLL_ADD` on
    /// `LinuxUring` or virtual process event on `SimEngine`) with optional `deadline` cancellation.
    pub async fn wait(
        &mut self,
        ctx: ShardCtx<'_>,
        deadline: Option<Deadline>,
    ) -> Result<ExitStatus, Errno> {
        if let Some(status) = self.reaped_status {
            return Ok(status);
        }

        match self.pidfd {
            #[cfg(target_os = "linux")]
            RawIoHandle::OsFd(fd) => loop {
                if let Some(sys_st) = carbyne_sys::sys::waitid_pidfd(fd, true)? {
                    let status = ExitStatus::from_sys(sys_st);
                    self.reaped_status = Some(status);
                    return Ok(status);
                }

                let _ = ctx.poll_ready(self.pidfd, POLLIN, deadline).await?;
            },
            #[cfg(not(target_os = "linux"))]
            RawIoHandle::OsFd(_) => Err(Errno::ENOSYS),
            RawIoHandle::Virtual { .. } => {
                let packed = ctx.poll_ready(self.pidfd, POLLIN, deadline).await?;
                let status = decode_virtual_exit_status(packed);
                self.reaped_status = Some(status);
                Ok(status)
            }
            RawIoHandle::DirectSlot { .. } => Err(Errno::EBADF),
        }
    }

    #[cfg(target_os = "linux")]
    fn reap_after_exec_failure_sync(&mut self) -> Result<Option<ExitStatus>, Errno> {
        let RawIoHandle::OsFd(fd) = self.pidfd else {
            return Ok(None);
        };

        let sys_st = carbyne_sys::sys::waitid_pidfd(fd, false)?;
        let st = sys_st.map(ExitStatus::from_sys);
        self.reaped_status = st;
        Ok(st)
    }
}

#[cfg(target_os = "linux")]
fn stage_cstr_in<'s>(
    scratch: &mut Arena<'s>,
    raw: &[u8],
) -> Result<&'s core::ffi::CStr, SpawnError> {
    if raw.contains(&0) {
        return Err(SpawnError::InteriorNul);
    }

    let buf = scratch.alloc_with(raw.len() + 1, |i| raw.get(i).copied().unwrap_or(0))?;
    core::ffi::CStr::from_bytes_with_nul(buf).map_err(|_| SpawnError::InteriorNul)
}

#[cfg(target_os = "linux")]
fn stage_cstr_table_in<'s>(
    scratch: &mut Arena<'s>,
    items: &[&[u8]],
) -> Result<&'s [carbyne_sys::sys::CStrPtr<'s>], SpawnError> {
    let staged_slices = scratch.alloc_with(items.len() + 1, |_| carbyne_sys::sys::CStrPtr::NULL)?;
    for (idx, &item) in items.iter().enumerate() {
        let c = stage_cstr_in(scratch, item)?;
        if let Some(slot) = staged_slices.get_mut(idx) {
            *slot = carbyne_sys::sys::CStrPtr::from_cstr(c);
        }
    }

    if let Some(last) = staged_slices.last_mut() {
        *last = carbyne_sys::sys::CStrPtr::NULL;
    }

    Ok(staged_slices)
}
