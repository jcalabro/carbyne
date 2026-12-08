#![forbid(unsafe_code)]
#![allow(clippy::future_not_send)]

//! Deterministic masked POSIX/Linux signal delivery via `signalfd` + completion I/O.
//!
//! Asynchronous signal handlers interrupt arbitrary instructions and force async-signal-safety
//! constraints across the entire program. Instead, `carbyne` masks asynchronous signals at thread
//! startup (`rt_sigprocmask`) and consumes them synchronously as ordinary `128`-byte completion
//! records via [`SignalCap::recv_batch`] / [`SignalCap::recv_one`] — identically on `LinuxUring`
//! and inside `SimEngine` (`sim.open_signal_cap` + `sim.inject_signal`).

use core::fmt;

use crate::ShardCtx;
use carbyne_io::{IoBuf, RawIoHandle};
use carbyne_sys::Errno;
use carbyne_sys::sys::clone::SigSet;
use carbyne_time::Deadline;

/// Exact byte size of a single Linux `struct signalfd_siginfo` record (`128` bytes).
pub const SIGNALFD_SIGINFO_BYTES: usize = 128;

/// Validated POSIX / Linux real-time signal number (`1..=64`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signal(u8);

impl Signal {
    pub const SIGHUP: Self = Self(1);
    pub const SIGINT: Self = Self(2);
    pub const SIGQUIT: Self = Self(3);
    pub const SIGILL: Self = Self(4);
    pub const SIGTRAP: Self = Self(5);
    pub const SIGABRT: Self = Self(6);
    pub const SIGBUS: Self = Self(7);
    pub const SIGFPE: Self = Self(8);
    pub const SIGKILL: Self = Self(9);
    pub const SIGUSR1: Self = Self(10);
    pub const SIGSEGV: Self = Self(11);
    pub const SIGUSR2: Self = Self(12);
    pub const SIGPIPE: Self = Self(13);
    pub const SIGALRM: Self = Self(14);
    pub const SIGTERM: Self = Self(15);
    pub const SIGCHLD: Self = Self(17);
    pub const SIGCONT: Self = Self(18);
    pub const SIGSTOP: Self = Self(19);
    pub const SIGTSTP: Self = Self(20);
    pub const SIGTTIN: Self = Self(21);
    pub const SIGTTOU: Self = Self(22);
    pub const SIGURG: Self = Self(23);
    pub const SIGXCPU: Self = Self(24);
    pub const SIGXFSZ: Self = Self(25);
    pub const SIGVTALRM: Self = Self(26);
    pub const SIGPROF: Self = Self(27);
    pub const SIGWINCH: Self = Self(28);
    pub const SIGIO: Self = Self(29);
    pub const SIGPWR: Self = Self(30);
    pub const SIGSYS: Self = Self(31);

    /// Constructs a [`Signal`] from `raw` (`1..=64`).
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        if raw >= 1 && raw <= 64 {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Constructs a POSIX real-time signal (`SIGRTMIN + offset`, `34..=64`).
    #[must_use]
    #[inline]
    pub const fn realtime(offset: u8) -> Option<Self> {
        let num = 34u8.saturating_add(offset);
        if num >= 34 && num <= 64 {
            Some(Self(num))
        } else {
            None
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0 as u32
    }

    /// Returns `true` if masking this signal in a `signalfd` is safe (i.e. NOT `SIGKILL`, `SIGSTOP`,
    /// or a synchronous hardware fault/trap signal like `SIGSEGV`/`SIGILL`/`SIGBUS`/`SIGFPE`).
    #[must_use]
    #[inline]
    pub const fn is_maskable_async(self) -> bool {
        !matches!(self.0, 4 | 5 | 6 | 7 | 8 | 9 | 11 | 19 | 31)
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {
            1 => "SIGHUP",
            2 => "SIGINT",
            3 => "SIGQUIT",
            4 => "SIGILL",
            5 => "SIGTRAP",
            6 => "SIGABRT",
            7 => "SIGBUS",
            8 => "SIGFPE",
            9 => "SIGKILL",
            10 => "SIGUSR1",
            11 => "SIGSEGV",
            12 => "SIGUSR2",
            13 => "SIGPIPE",
            14 => "SIGALRM",
            15 => "SIGTERM",
            17 => "SIGCHLD",
            18 => "SIGCONT",
            19 => "SIGSTOP",
            20 => "SIGTSTP",
            28 => "SIGWINCH",
            31 => "SIGSYS",
            _ => "SIGRT",
        }
    }
}

impl fmt::Debug for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.name(), self.0)
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Error returned when adding an unmaskable or synchronous fault signal to a [`SignalSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalError {
    /// Cannot mask `SIGKILL`, `SIGSTOP`, or synchronous fault signals (`SIGSEGV`, `SIGILL`, etc.).
    UnmaskableSignal(Signal),
}

impl fmt::Display for SignalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnmaskableSignal(sig) => write!(f, "signal {sig:?} cannot be masked"),
        }
    }
}

impl core::error::Error for SignalError {}

/// Validated set of maskable asynchronous [`Signal`]s for [`SignalCap`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignalSet {
    raw: SigSet,
}

impl SignalSet {
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            raw: SigSet::empty(),
        }
    }

    /// Standard daemon graceful-shutdown & reload mask (`SIGINT | SIGTERM | SIGHUP | SIGQUIT`).
    #[must_use]
    pub const fn shutdown_and_reload() -> Self {
        let mut s = SigSet::empty();
        s.insert(Signal::SIGINT.as_u32());
        s.insert(Signal::SIGTERM.as_u32());
        s.insert(Signal::SIGHUP.as_u32());
        s.insert(Signal::SIGQUIT.as_u32());
        Self { raw: s }
    }

    /// Adds `sig` to this set, rejecting synchronous hardware fault and unmaskable signals.
    pub const fn with(mut self, sig: Signal) -> Result<Self, SignalError> {
        if !sig.is_maskable_async() {
            return Err(SignalError::UnmaskableSignal(sig));
        }

        self.raw.insert(sig.as_u32());
        Ok(self)
    }

    /// Inserts `sig`, returning `Err(SignalError::UnmaskableSignal(sig))` if unmaskable.
    pub const fn insert(&mut self, sig: Signal) -> Result<(), SignalError> {
        if !sig.is_maskable_async() {
            return Err(SignalError::UnmaskableSignal(sig));
        }

        self.raw.insert(sig.as_u32());
        Ok(())
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, sig: Signal) -> bool {
        self.raw.contains(sig.as_u32())
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.raw.raw_bits() == 0
    }

    #[must_use]
    #[inline]
    pub const fn as_sigset(self) -> SigSet {
        self.raw
    }
}

/// Decoded `128`-byte `signalfd_siginfo` event delivered through [`SignalCap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalInfo {
    pub signal: Signal,
    pub errno: i32,
    pub code: i32,
    pub sender_pid: u32,
    pub sender_uid: u32,
    pub status: i32,
    pub value_u64: u64,
}

impl SignalInfo {
    /// Encodes this [`SignalInfo`] into the exact `128`-byte Linux UAPI `struct signalfd_siginfo`
    /// binary layout (used by `SimEngine` so simulated and kernel `signalfd` reads share 100% of
    /// userspace decoding code!).
    #[must_use]
    pub fn encode_raw(self) -> [u8; SIGNALFD_SIGINFO_BYTES] {
        let mut buf = [0u8; SIGNALFD_SIGINFO_BYTES];
        buf[0..4].copy_from_slice(&self.signal.as_u32().to_ne_bytes());
        buf[4..8].copy_from_slice(&self.errno.to_ne_bytes());
        buf[8..12].copy_from_slice(&self.code.to_ne_bytes());
        buf[12..16].copy_from_slice(&self.sender_pid.to_ne_bytes());
        buf[16..20].copy_from_slice(&self.sender_uid.to_ne_bytes());
        buf[40..44].copy_from_slice(&self.status.to_ne_bytes());
        buf[48..56].copy_from_slice(&self.value_u64.to_ne_bytes());
        buf
    }

    /// Decodes one `128`-byte `struct signalfd_siginfo` record.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::similar_names)]
    pub fn decode_raw(raw: &[u8; SIGNALFD_SIGINFO_BYTES]) -> Option<Self> {
        let signo = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if signo == 0 || signo > 64 {
            return None;
        }

        let signal = Signal::from_raw(signo as u8)?;
        let errno = i32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let code = i32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let sender_pid = u32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let sender_uid = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let status = i32::from_ne_bytes([raw[40], raw[41], raw[42], raw[43]]);
        let value_u64 = u64::from_ne_bytes([
            raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
        ]);

        Some(Self {
            signal,
            errno,
            code,
            sender_pid,
            sender_uid,
            status,
            value_u64,
        })
    }
}

/// Move-only capability handle to a masked `signalfd` (or `SimEngine` virtual signal channel).
#[derive(Debug)]
pub struct SignalCap {
    handle: RawIoHandle,
    mask: SignalSet,
}

impl Drop for SignalCap {
    fn drop(&mut self) {
        if let RawIoHandle::OsFd(fd) = self.handle
            && fd.as_raw() >= 0
        {
            let _ = carbyne_sys::sys::close_fd(fd);
        }
    }
}

impl SignalCap {
    /// Wraps a raw OS or `SimEngine` virtual signal handle.
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle, mask: SignalSet) -> Self {
        Self { handle, mask }
    }

    /// Atomically blocks `mask` on the calling thread (`SIG_BLOCK`) and opens a non-blocking,
    /// `O_CLOEXEC` Linux `signalfd4`, returning `(SignalCap, previous_thread_sigmask)`.
    #[cfg(target_os = "linux")]
    pub fn open_masked(mask: SignalSet) -> Result<(Self, SigSet), Errno> {
        if mask.is_empty() {
            return Err(Errno::EINVAL);
        }

        let prev = carbyne_sys::sys::block_signals(mask.as_sigset())?;
        match carbyne_sys::sys::signalfd_open_or_update(None, mask.as_sigset()) {
            Ok(fd) => Ok((
                Self {
                    handle: RawIoHandle::OsFd(fd),
                    mask,
                },
                prev,
            )),
            Err(err) => {
                let _ = carbyne_sys::sys::clone::restore_sigmask(prev);
                Err(err)
            }
        }
    }

    /// Updates the watched [`SignalSet`] on an existing OS `SignalCap` (blocking any newly added
    /// signals on the calling thread first, restoring the prior mask if `signalfd4` fails).
    #[cfg(target_os = "linux")]
    pub fn reconfigure(&mut self, new_mask: SignalSet) -> Result<(), Errno> {
        if new_mask.is_empty() {
            return Err(Errno::EINVAL);
        }

        let RawIoHandle::OsFd(fd) = self.handle else {
            return Err(Errno::EOPNOTSUPP);
        };

        let prev = carbyne_sys::sys::block_signals(new_mask.as_sigset())?;
        if let Err(err) = carbyne_sys::sys::signalfd_open_or_update(Some(fd), new_mask.as_sigset())
        {
            let _ = carbyne_sys::sys::clone::restore_sigmask(prev);
            return Err(err);
        }

        self.mask = new_mask;
        Ok(())
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    #[inline]
    pub const fn mask(&self) -> SignalSet {
        self.mask
    }

    /// Consumes this `SignalCap` without running `Drop::close_fd`, returning its raw handle for
    /// explicit async `ctx.close_raw(...)` if desired.
    #[must_use]
    pub const fn into_raw(self) -> RawIoHandle {
        let h = self.handle;
        core::mem::forget(self);
        h
    }

    /// Asynchronously closes this `SignalCap` on `ctx`'s completion ring (releasing both OS
    /// `signalfd` descriptors and `SimEngine` virtual signal slots).
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), Errno> {
        ctx.close_raw(self.into_raw(), None).await
    }

    /// Asynchronously reads `1..=max_records` (`128 B` each) `signalfd_siginfo` records into `buf`
    /// in a single completion operation, returning `(Ok(record_count), buf)`.
    ///
    /// Decode the returned records with [`Self::decode_batch`].
    pub async fn recv_batch<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, Errno>, IoBuf<'a>) {
        let max_records = buf.capacity() / SIGNALFD_SIGINFO_BYTES;
        if max_records == 0 {
            return (Err(Errno::EINVAL), buf);
        }

        let max_bytes = max_records * SIGNALFD_SIGINFO_BYTES;
        let (res, out_buf) = ctx.read_stream(self.handle, buf, max_bytes, deadline).await;
        match res {
            Ok(n_bytes) if n_bytes >= SIGNALFD_SIGINFO_BYTES => {
                (Ok(n_bytes / SIGNALFD_SIGINFO_BYTES), out_buf)
            }
            Ok(_) => (Err(Errno::EAGAIN), out_buf),
            Err(err) => (Err(err), out_buf),
        }
    }

    /// Asynchronously awaits a single [`SignalInfo`] using `buf` (`capacity >= 128`).
    pub async fn recv_one<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<SignalInfo, Errno>, IoBuf<'a>) {
        if buf.capacity() < SIGNALFD_SIGINFO_BYTES {
            return (Err(Errno::EINVAL), buf);
        }

        let (res, out_buf) = ctx
            .read_stream(self.handle, buf, SIGNALFD_SIGINFO_BYTES, deadline)
            .await;
        match res {
            Ok(n) if n >= SIGNALFD_SIGINFO_BYTES => {
                let mut one = [SignalInfo {
                    signal: Signal::SIGINT,
                    errno: 0,
                    code: 0,
                    sender_pid: 0,
                    sender_uid: 0,
                    status: 0,
                    value_u64: 0,
                }; 1];

                if Self::decode_batch(out_buf.as_slice(), &mut one) == 1 {
                    (Ok(one[0]), out_buf)
                } else {
                    (Err(Errno::EPROTO), out_buf)
                }
            }
            Ok(_) => (Err(Errno::EAGAIN), out_buf),
            Err(err) => (Err(err), out_buf),
        }
    }

    /// Decodes up to `out.len()` [`SignalInfo`] structs from `bytes` (populated by [`Self::recv_batch`]).
    #[must_use]
    pub fn decode_batch(bytes: &[u8], out: &mut [SignalInfo]) -> usize {
        let mut count = 0usize;
        let mut offset = 0usize;
        while count < out.len() && offset.saturating_add(SIGNALFD_SIGINFO_BYTES) <= bytes.len() {
            let Some(chunk) = bytes.get(offset..offset + SIGNALFD_SIGINFO_BYTES) else {
                break;
            };

            let Ok(arr) = <&[u8; SIGNALFD_SIGINFO_BYTES]>::try_from(chunk) else {
                break;
            };

            if let Some(info) = SignalInfo::decode_raw(arr)
                && let Some(dst) = out.get_mut(count)
            {
                *dst = info;
                count += 1;
            }

            offset += SIGNALFD_SIGINFO_BYTES;
        }

        count
    }

    /// Synchronously drains up to `out.len()` already-pending signals without blocking (`EAGAIN` -> `Ok(0)`).
    #[cfg(target_os = "linux")]
    pub fn try_recv_batch(&self, out: &mut [SignalInfo]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }

        let RawIoHandle::OsFd(fd) = self.handle else {
            return Err(Errno::EOPNOTSUPP);
        };

        let mut raw_buf = [0u8; SIGNALFD_SIGINFO_BYTES * 8];
        let mut total = 0usize;
        while total < out.len() {
            let rem_slots = (out.len() - total).min(8);
            let req_bytes = rem_slots * SIGNALFD_SIGINFO_BYTES;
            let Some(win) = raw_buf.get_mut(..req_bytes) else {
                break;
            };

            match carbyne_sys::sys::read_fd(fd, win) {
                Ok(n) if n >= SIGNALFD_SIGINFO_BYTES => {
                    if let (Some(src), Some(dst)) = (win.get(..n), out.get_mut(total..)) {
                        let decoded = Self::decode_batch(src, dst);
                        total += decoded;
                    }

                    if n < req_bytes {
                        break;
                    }
                }
                Ok(_) | Err(Errno::EAGAIN) => break,
                Err(Errno::EINTR) => {}
                Err(err) => return Err(err),
            }
        }

        Ok(total)
    }
}

/// Sends `sig` to the calling thread (`tgkill(getpid(), gettid(), sig)`), useful for waking or
/// testing a thread-local [`SignalCap`] deterministically.
#[cfg(target_os = "linux")]
#[inline]
pub fn send_signal_to_calling_thread(sig: Signal) -> Result<(), Errno> {
    carbyne_sys::sys::send_signal_thread(
        carbyne_sys::sys::current_pid(),
        carbyne_sys::sys::clone::current_tid(),
        sig.as_u32(),
    )
}

/// Sends `sig` to process `pid` (`kill(pid, sig)`). Prefer `ChildProcess::send_signal` (`pidfd_send_signal`)
/// whenever a `ChildProcess` handle is available!
#[cfg(target_os = "linux")]
#[inline]
pub fn send_signal_to_pid(pid: u32, sig: Signal) -> Result<(), Errno> {
    carbyne_sys::sys::send_signal_pid(pid, sig.as_u32())
}
