#![forbid(unsafe_code)]
#![allow(clippy::future_not_send)]

//! Deterministic async signal delivery via completion I/O (`signalfd` on Linux, `EVFILT_SIGNAL`
//! on Darwin, and virtual signal channels inside `SimEngine`).

use core::cell::Cell;
use core::fmt;

use crate::ShardCtx;
use carbyne_io::{IoBuf, RawIoHandle};
use carbyne_sys::OsError;
pub use carbyne_sys::signal::{SIGNAL_WIRE_BYTES, Signal, SignalInfo};
use carbyne_time::Deadline;

/// Fixed byte size (`128` bytes) of one buffered signal record in [`SignalCap::recv_batch`].
pub const SIGNALFD_SIGINFO_BYTES: usize = SIGNAL_WIRE_BYTES;

/// Error returned when adding an unmaskable or synchronous fault signal to a [`SignalSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalError {
    /// Cannot watch `SIGKILL`, `SIGSTOP`, or synchronous fault signals (`SIGSEGV`, `SIGILL`, etc.).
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

/// Validated set of watchable asynchronous [`Signal`]s for [`SignalCap`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SignalSet {
    raw: carbyne_sys::signal::SignalSet,
}

impl SignalSet {
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            raw: carbyne_sys::signal::SignalSet::empty(),
        }
    }

    /// Standard daemon graceful-shutdown & reload mask (`SIGINT | SIGTERM | SIGHUP | SIGQUIT`).
    #[must_use]
    pub const fn shutdown_and_reload() -> Self {
        let s = carbyne_sys::signal::SignalSet::empty()
            .with(Signal::SIGINT)
            .with(Signal::SIGTERM)
            .with(Signal::SIGHUP)
            .with(Signal::SIGQUIT);
        Self { raw: s }
    }

    /// Adds `sig` to this set, rejecting synchronous hardware fault and unmaskable signals.
    pub const fn with(mut self, sig: Signal) -> Result<Self, SignalError> {
        if !sig.is_maskable_async() {
            return Err(SignalError::UnmaskableSignal(sig));
        }

        self.raw.insert(sig);
        Ok(self)
    }

    /// Inserts `sig`, returning `Err(SignalError::UnmaskableSignal(sig))` if unmaskable.
    pub const fn insert(&mut self, sig: Signal) -> Result<(), SignalError> {
        if !sig.is_maskable_async() {
            return Err(SignalError::UnmaskableSignal(sig));
        }

        self.raw.insert(sig);
        Ok(())
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, sig: Signal) -> bool {
        self.raw.contains(sig)
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.raw.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn as_sys_set(self) -> carbyne_sys::signal::SignalSet {
        self.raw
    }
}

/// Move-only capability handle to an async signal channel (OS descriptor or `SimEngine` virtual channel).
#[derive(Debug)]
pub struct SignalCap {
    pub(crate) handle: RawIoHandle,
    pub(crate) mask: SignalSet,
    #[allow(dead_code)]
    pub(crate) pending_counts: [Cell<u32>; 32],
    pub(crate) owns_dispositions: bool,
}

impl Drop for SignalCap {
    fn drop(&mut self) {
        if let RawIoHandle::OsFd(fd) = self.handle {
            if self.owns_dispositions {
                crate::platform::release_signal_cap_dispositions(self.mask);
                self.owns_dispositions = false;
            }
            let _ = carbyne_sys::os::fs::close(fd);
        }
    }
}

impl SignalCap {
    /// Wraps a raw OS or `SimEngine` virtual signal handle.
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle, mask: SignalSet) -> Self {
        Self {
            handle,
            mask,
            pending_counts: [const { Cell::new(0) }; 32],
            owns_dispositions: false,
        }
    }

    #[allow(dead_code)]
    #[must_use]
    #[inline]
    pub(crate) const fn from_owned_os(handle: RawIoHandle, mask: SignalSet) -> Self {
        Self {
            handle,
            mask,
            pending_counts: [const { Cell::new(0) }; 32],
            owns_dispositions: true,
        }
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

    /// Consumes this `SignalCap` without running `Drop::close`, returning its raw handle.
    #[must_use]
    pub fn into_raw(self) -> RawIoHandle {
        if self.owns_dispositions && matches!(self.handle, RawIoHandle::OsFd(_)) {
            crate::platform::release_signal_cap_dispositions(self.mask);
        }
        let h = self.handle;
        core::mem::forget(self);
        h
    }

    /// Asynchronously closes this `SignalCap` on `ctx`'s completion ring.
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), OsError> {
        ctx.close_raw(self.into_raw(), None).await
    }

    /// Asynchronously reads `1..=max_records` (`128 B` each) signal records into `buf`
    /// in a single completion operation, returning `(Ok(record_count), buf)`.
    pub async fn recv_batch<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        let max_records = buf.capacity() / SIGNAL_WIRE_BYTES;
        if max_records == 0 {
            return (Err(OsError::invalid_input()), buf);
        }

        let max_bytes = max_records * SIGNAL_WIRE_BYTES;
        let (res, out_buf) =
            crate::platform::read_signal_stream(self, ctx, buf, max_bytes, deadline).await;
        match res {
            Ok(n_bytes) if n_bytes >= SIGNAL_WIRE_BYTES => {
                (Ok(n_bytes / SIGNAL_WIRE_BYTES), out_buf)
            }
            Ok(_) => (Err(OsError::would_block()), out_buf),
            Err(err) => (Err(err), out_buf),
        }
    }

    /// Asynchronously awaits a single [`SignalInfo`] using `buf` (`capacity >= 128`).
    pub async fn recv_one<'a>(
        &self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<SignalInfo, OsError>, IoBuf<'a>) {
        if buf.capacity() < SIGNAL_WIRE_BYTES {
            return (Err(OsError::invalid_input()), buf);
        }

        let (res, out_buf) =
            crate::platform::read_signal_stream(self, ctx, buf, SIGNAL_WIRE_BYTES, deadline).await;
        match res {
            Ok(n) if n >= SIGNAL_WIRE_BYTES => {
                let mut one = [SignalInfo::new(Signal::SIGINT); 1];
                if Self::decode_batch(out_buf.as_slice(), &mut one) == 1 {
                    (Ok(one[0]), out_buf)
                } else {
                    (Err(OsError::protocol()), out_buf)
                }
            }
            Ok(_) => (Err(OsError::would_block()), out_buf),
            Err(err) => (Err(err), out_buf),
        }
    }

    /// Decodes up to `out.len()` [`SignalInfo`] structs from `bytes` (populated by [`Self::recv_batch`]).
    #[must_use]
    pub fn decode_batch(bytes: &[u8], out: &mut [SignalInfo]) -> usize {
        let mut count = 0usize;
        let mut offset = 0usize;
        while count < out.len() && offset.saturating_add(SIGNAL_WIRE_BYTES) <= bytes.len() {
            let Some(chunk) = bytes.get(offset..offset + SIGNAL_WIRE_BYTES) else {
                break;
            };

            let Ok(arr) = <&[u8; SIGNAL_WIRE_BYTES]>::try_from(chunk) else {
                break;
            };

            let decoded = SignalInfo::decode_wire(arr)
                .or_else(|| crate::platform::decode_os_signal_record(arr));
            if let Some(info) = decoded
                && let Some(dst) = out.get_mut(count)
            {
                *dst = info;
                count += 1;
            }

            offset += SIGNAL_WIRE_BYTES;
        }

        count
    }
}

#[allow(unused_imports, unreachable_pub)]
pub use crate::platform::signal_ext::*;
