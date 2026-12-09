#![forbid(unsafe_code)]
#![allow(clippy::future_not_send)]

//! Capability-oriented child process management and typed unidirectional stdio pipes.

use core::fmt;

use super::__sim_signal::{Signal, SignalSet};
use crate::ShardCtx;
use carbyne_alloc::AllocError;
use carbyne_bytes::ByteBuf;
use carbyne_io::{DirCap, FileCap, Interest, IoBuf, RawIoHandle, SendAllError};
use carbyne_sys::{Fd, OsError, ProcessArgs};
use carbyne_time::Deadline;

const VIRT_STATUS_SIGNALED_BIT: u32 = 1 << 29;

/// Encodes an [`ExitStatus`] into a non-negative 31-bit virtual `PollAdd` CQE result for `SimEngine`.
#[must_use]
#[inline]
#[allow(clippy::cast_sign_loss)]
#[doc(hidden)]
pub const fn encode_virtual_exit_status(status: ExitStatus) -> u32 {
    match status {
        ExitStatus::Exited(code) => (code as u32) & 0x0FFF_FFFF,
        ExitStatus::Signaled(sig) => VIRT_STATUS_SIGNALED_BIT | (sig.index() as u32),
    }
}

/// Decodes an [`ExitStatus`] from a virtual `PollAdd` CQE result produced by [`encode_virtual_exit_status`].
#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub(crate) const fn decode_virtual_exit_status(packed: u32) -> ExitStatus {
    if (packed & VIRT_STATUS_SIGNALED_BIT) != 0 {
        let idx = (packed & 0xFF) as u8;
        if let Some(sig) = Signal::from_index(idx) {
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
        if let RawIoHandle::OsFd(fd) = self.handle {
            let _ = carbyne_sys::os::fs::close(fd);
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

    /// Asynchronously closes this pipe handle on `ctx`'s completion ring.
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), OsError> {
        ctx.close_raw(self.into_raw(), None).await
    }

    /// Reads `1..=buf.capacity()` bytes from this pipe (`Ok(0)` at `EOF` when all writers close).
    pub async fn read_some<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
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
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        let mut total = 0usize;
        loop {
            let (res, returned) = self.read_some(ctx, scratch_buf, deadline).await;
            scratch_buf = returned;
            match res {
                Ok(0) => return (Ok(total), scratch_buf),
                Ok(n) => {
                    let Some(chunk) = scratch_buf.as_slice().get(..n) else {
                        return (Err(OsError::protocol()), scratch_buf);
                    };

                    if dst.put_slice(chunk).is_err() {
                        return (Err(OsError::no_space()), scratch_buf);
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
        if let RawIoHandle::OsFd(fd) = self.handle {
            let _ = carbyne_sys::os::fs::close(fd);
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

    /// Asynchronously closes this pipe writer on `ctx`'s completion ring, delivering `EOF`.
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), OsError> {
        ctx.close_raw(self.into_raw(), None).await
    }
}

/// Creates a connected `(PipeReadCap, PipeWriteCap)` `O_CLOEXEC` pipe pair.
pub fn pipe_pair() -> Result<(PipeReadCap, PipeWriteCap), OsError> {
    let (r, w) = carbyne_sys::os::fs::pipe_cloexec()?;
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
    /// Execute an open [`FileCap`] directly (Linux `execveat(AT_EMPTY_PATH)`).
    File(&'a FileCap),

    /// Execute `path` relative to `dir`.
    AtDir { dir: &'a DirCap, path: &'a [u8] },

    /// Execute `path` relative to cwd (or absolute path).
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

    /// Underlying OS spawn operation failed.
    Os(OsError),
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
            Self::Os(e) => write!(f, "process spawn failed: {e}"),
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

impl From<OsError> for SpawnError {
    #[inline]
    fn from(err: OsError) -> Self {
        Self::Os(err)
    }
}

/// Explicit zero-heap child process configuration (`carbyne::process::ProcessCommand`).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct ProcessCommand<'a> {
    pub(crate) executable: ExecutableSpec<'a>,
    pub(crate) argv: &'a [&'a [u8]],
    pub(crate) envp: &'a [&'a [u8]],
    pub(crate) inherit_from: Option<ProcessArgs>,
    pub(crate) stdin: StdioSpec,
    pub(crate) stdout: StdioSpec,
    pub(crate) stderr: StdioSpec,
    pub(crate) current_dir: Option<&'a DirCap>,
    pub(crate) child_sigmask: SignalSet,
    pub(crate) kill_on_parent_death: Option<Signal>,
}

impl<'a> ProcessCommand<'a> {
    /// Starts configuring a child process for `executable` with explicit `argv`.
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
            child_sigmask: SignalSet::empty(),
            kill_on_parent_death: None,
        }
    }

    /// Sets explicit `"KEY=VALUE"` environment entries.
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

    /// Overrides the signal mask installed in the child before exec (defaults to empty).
    #[must_use]
    #[inline]
    pub const fn child_sigmask(mut self, mask: SignalSet) -> Self {
        self.child_sigmask = mask;
        self
    }

    /// Configures parent-death signal delivery where supported (Linux `PR_SET_PDEATHSIG`).
    #[must_use]
    #[inline]
    pub const fn kill_on_parent_death(mut self, sig: Signal) -> Self {
        self.kill_on_parent_death = Some(sig);
        self
    }
}

/// Newly spawned [`ChildProcess`] together with any leased parent-side stdio pipes.
#[derive(Debug)]
pub struct SpawnedChild {
    pub child: ChildProcess,
    pub stdin: Option<PipeWriteCap>,
    pub stdout: Option<PipeReadCap>,
    pub stderr: Option<PipeReadCap>,
}

/// Move-only capability handle to a live or exited child process.
#[derive(Debug)]
pub struct ChildProcess {
    pub(crate) pid: u32,
    pub(crate) pidfd: RawIoHandle,
    pub(crate) os_pid_only: bool,
    pub(crate) reaped: bool,
    pub(crate) reaped_status: Option<ExitStatus>,
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        if self.os_pid_only {
            crate::platform::drop_os_child_pid(
                self.pid,
                &mut self.reaped,
                self.reaped_status.is_some(),
            );
        } else if let RawIoHandle::OsFd(fd) = self.pidfd {
            crate::platform::drop_os_child_fd(fd, self.reaped || self.reaped_status.is_some());
        }
    }
}

impl ChildProcess {
    /// Constructs a [`ChildProcess`] from a raw OS or `SimEngine` virtual process handle.
    #[must_use]
    #[inline]
    pub const fn from_raw(pid: u32, pidfd: RawIoHandle) -> Self {
        Self {
            pid,
            pidfd,
            os_pid_only: false,
            reaped: false,
            reaped_status: None,
        }
    }

    #[allow(dead_code)]
    #[must_use]
    #[inline]
    pub(crate) const fn from_os_pid(pid: u32) -> Self {
        Self {
            pid,
            pidfd: RawIoHandle::DirectSlot {
                slot: 0,
                generation: 0,
            },
            os_pid_only: true,
            reaped: false,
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

    /// Asynchronously awaits child termination on `ctx`'s completion ring with optional `deadline`.
    pub async fn wait(
        &mut self,
        ctx: ShardCtx<'_>,
        deadline: Option<Deadline>,
    ) -> Result<ExitStatus, OsError> {
        if let Some(status) = self.reaped_status {
            return Ok(status);
        }

        if self.os_pid_only {
            let status =
                crate::platform::wait_os_pid(self.pid, &mut self.reaped, ctx, deadline).await?;
            self.reaped_status = Some(status);
            self.reaped = true;
            return Ok(status);
        }

        match self.pidfd {
            RawIoHandle::OsFd(fd) => {
                let status = crate::platform::wait_os_child(fd, ctx, deadline).await?;
                self.reaped_status = Some(status);
                self.reaped = true;
                Ok(status)
            }
            RawIoHandle::Virtual { .. } => {
                let packed = ctx
                    .poll_ready(self.pidfd, Interest::READABLE, deadline)
                    .await?;
                let status = decode_virtual_exit_status(packed);
                self.reaped_status = Some(status);
                self.reaped = true;
                Ok(status)
            }
            RawIoHandle::DirectSlot { .. } => Err(OsError::bad_handle()),
        }
    }
}
