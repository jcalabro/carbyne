//! Target-specific runtime modules, OS reactor aliases, and Linux/Darwin extensions.
//!
//! All `target_os` / `target_vendor` / `target_arch` gating for `carbyne-runtime` is isolated
//! inside this module so the rest of the crate remains OS-neutral.

#[doc(hidden)]
#[path = "process/mod.rs"]
pub mod __sim_process;
#[doc(hidden)]
#[path = "signal/mod.rs"]
pub mod __sim_signal;

/// Internal bridge allowing `carbyne-sim` to run deterministic virtual IPC tests across all
/// targets (including iOS Simulator) while keeping OS `process`/`signal` absent from the public API.
#[doc(hidden)]
pub mod __sim_ipc {
    pub use super::__sim_process as process;
    pub use super::__sim_signal as signal;
}

/// Subprocess spawning and reaping (omitted on `target_os = "ios"` at compile time).
#[cfg(not(target_os = "ios"))]
pub use __sim_process as process;

/// Async signal delivery (omitted on `target_os = "ios"` and under `feature = "hosted"`).
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub use __sim_signal as signal;

#[cfg(not(target_arch = "wasm32"))]
#[path = "thread/mod.rs"]
pub mod thread;

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[path = "sharded.rs"]
pub mod sharded;

#[cfg(target_os = "linux")]
#[path = "uring.rs"]
pub mod uring;

#[cfg(target_os = "linux")]
#[path = "uring_reactor.rs"]
pub mod uring_reactor;

#[cfg(target_vendor = "apple")]
#[path = "kqueue_reactor.rs"]
pub mod kqueue_reactor;

#[cfg(target_os = "linux")]
pub use carbyne_sys::os::linux::{CpuSet, ReusePortSteer, attach_reuseport_cbpf, parse_cpu_list};
#[cfg(target_vendor = "apple")]
pub use kqueue_reactor::{
    DarwinSharedTcpListener, KqueueProvidedBufGroup, KqueueReactor, KqueueReactorConfig,
    KqueueRemoteWake,
};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub use sharded::{ShardRuntime, ShardedConfig, ShardedError, ShardedMaps, ShardedRuntime};
#[cfg(target_os = "linux")]
pub use uring_reactor::{UringReactor, UringReactorConfig};

/// Active OS completion reactor for the current target (`UringReactor` on Linux;
/// `KqueueReactor` on Darwin).
#[cfg(target_os = "linux")]
pub type OsReactor<'a> = UringReactor<'a>;

/// Active OS completion reactor for the current target (`UringReactor` on Linux;
/// `KqueueReactor` on Darwin).
#[cfg(target_vendor = "apple")]
pub type OsReactor<'a> = KqueueReactor<'a>;

/// Configuration for [`OsReactor`].
#[cfg(target_os = "linux")]
pub type OsReactorConfig = UringReactorConfig;

/// Configuration for [`OsReactor`].
#[cfg(target_vendor = "apple")]
pub type OsReactorConfig = KqueueReactorConfig;

/// Portable multi-shard TCP listener (`SO_REUSEPORT` per shard on Linux; single shared socket
/// with accept-token rotation on Darwin).
#[cfg(target_os = "linux")]
pub type SharedTcpListener = LinuxSharedTcpListener;

/// Portable multi-shard TCP listener (`SO_REUSEPORT` per shard on Linux; single shared socket
/// with accept-token rotation on Darwin).
#[cfg(target_vendor = "apple")]
pub type SharedTcpListener = DarwinSharedTcpListener;

use core::cell::Cell;

use carbyne_io::RawIoHandle;
use carbyne_sys::signal::SignalInfo;
use carbyne_sys::{Fd, OsError};
use carbyne_time::Deadline;

use crate::ShardCtx;
use __sim_ipc::process::ExitStatus;

#[inline]
#[allow(clippy::cast_possible_wrap, clippy::missing_const_for_fn)]
pub(crate) fn decode_returned_os_fd(raw_val: u32) -> RawIoHandle {
    #[cfg(target_os = "linux")]
    {
        use carbyne_sys::os::linux::FromRawFd as _;
        RawIoHandle::OsFd(Fd::from_raw_fd(raw_val as i32))
    }

    #[cfg(target_vendor = "apple")]
    {
        use carbyne_sys::os::darwin::FromRawFd as _;
        RawIoHandle::OsFd(Fd::from_raw_fd(raw_val as i32))
    }

    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        RawIoHandle::unpack_virtual_u32(raw_val)
    }
}

#[inline]
pub(crate) fn decode_returned_direct_fd(raw_val: u32, next_gen: &Cell<u32>) -> RawIoHandle {
    #[cfg(target_os = "linux")]
    {
        let g = next_gen.get();
        next_gen.set(g.wrapping_add(1).max(1));
        RawIoHandle::DirectSlot {
            slot: raw_val,
            generation: g,
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = next_gen;
        decode_returned_os_fd(raw_val)
    }
}

// =============================================================================
// Thread Affinity Extensions (Linux-only; omitted on Darwin/iOS/wasm32)
// =============================================================================

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlatformThreadAffinity {
    mask: Option<CpuSet>,
    strict: bool,
}

#[cfg(target_os = "linux")]
impl PlatformThreadAffinity {
    #[must_use]
    #[inline]
    pub(crate) const fn none() -> Self {
        Self {
            mask: None,
            strict: true,
        }
    }
}

#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn apply_thread_affinity(affinity: &PlatformThreadAffinity) -> Result<(), OsError> {
    if let Some(mask) = &affinity.mask
        && let Err(err) = carbyne_sys::os::linux::set_thread_affinity(mask)
        && affinity.strict
    {
        return Err(err);
    }

    Ok(())
}

#[cfg(target_os = "linux")]
impl thread::ThreadConfig {
    /// Pins the worker thread strictly to logical core `cpu_id` via `sched_setaffinity(2)`.
    #[must_use]
    #[inline]
    pub fn pinned(cpu_id: u16) -> Option<Self> {
        let mask = CpuSet::single(cpu_id)?;
        Some(Self {
            affinity: PlatformThreadAffinity {
                mask: Some(mask),
                strict: true,
            },
        })
    }

    /// Pins the worker thread to an explicit Linux [`CpuSet`].
    #[must_use]
    #[inline]
    pub const fn with_affinity(mut self, mask: CpuSet, strict: bool) -> Self {
        self.affinity = PlatformThreadAffinity {
            mask: Some(mask),
            strict,
        };
        self
    }
}

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlatformThreadAffinity;

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
impl PlatformThreadAffinity {
    #[must_use]
    #[inline]
    pub(crate) const fn none() -> Self {
        Self
    }
}

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
#[inline]
#[allow(clippy::trivially_copy_pass_by_ref, clippy::unnecessary_wraps)]
pub(crate) const fn apply_thread_affinity(
    _affinity: &PlatformThreadAffinity,
) -> Result<(), OsError> {
    Ok(())
}

// =============================================================================
// SMP Remote Wakeup & Linux io_uring Hooks
// =============================================================================

#[allow(unsafe_code, clippy::missing_const_for_fn)]
pub(crate) unsafe fn wake_remote_handle(rw: *mut ()) -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Caller guarantees `rw` points to a registered `&RemoteWakeHandle`.
        let handle = unsafe { &*rw.cast::<uring::RemoteWakeHandle>() };
        handle.wake().is_ok()
    }

    #[cfg(target_vendor = "apple")]
    {
        // SAFETY: Caller guarantees `rw` points to a registered `&KqueueRemoteWake`.
        let handle = unsafe { &*rw.cast::<KqueueRemoteWake>() };
        handle.wake().is_ok()
    }

    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = rw;
        false
    }
}

#[cfg(target_os = "linux")]
mod smp_linux {
    use core::ptr;
    use core::sync::atomic::Ordering;

    use carbyne_io::ShardId;
    use carbyne_sys::Fd;
    use carbyne_sys::os::linux::{AsRawFd as _, FromRawFd as _};

    use crate::sync::smp::{
        STATE_SLEEPING, STATE_WAKING, SleepDecision, SmpEndpoint, SmpLocal, SmpMesh,
    };
    use crate::uring::{LinuxUring, RemoteWakeHandle};

    impl<'a, M: Send + 'a> SmpMesh<'a, M> {
        /// Fallback wake invoked when an asynchronous `IORING_OP_MSG_RING` CQE reports an error.
        pub(crate) fn fallback_wake_peer(&self, dst: ShardId) {
            if let Some(node) = self.shards.get(dst.as_usize()) {
                self.force_wake_claimed_node(node);
            }
        }

        pub(crate) fn wake_shard_via_ring(&self, dst: ShardId, sender_ring: &mut LinuxUring<'_>) {
            let Some(node) = self.shards.get(dst.as_usize()) else {
                return;
            };

            if node.sleep_state.load(Ordering::SeqCst) != STATE_SLEEPING {
                return;
            }

            if node
                .sleep_state
                .compare_exchange(
                    STATE_SLEEPING,
                    STATE_WAKING,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
            {
                return;
            }

            let _ = node.wakeups_received.fetch_add(1, Ordering::Relaxed);

            let rfd = node.ring_fd.load(Ordering::Acquire);
            if rfd >= 0 && sender_ring.push_wakeup_msg_ring(Fd::from_raw_fd(rfd), dst.as_u16()) {
                return;
            }

            self.force_wake_claimed_node(node);
        }
    }

    impl<'a, M: Send + 'a> SmpEndpoint<'_, 'a, M> {
        /// Registers this shard's `LinuxUring` descriptor and `Sync` `RemoteWakeHandle` so sleeping
        /// wakeups use `IORING_OP_MSG_RING` or `eventfd`.
        pub fn bind_uring_wakeup(&self, ring_fd: Fd, remote_wake: &'a RemoteWakeHandle) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.remote_wake.store(
                    ptr::from_ref(remote_wake).cast::<()>().cast_mut(),
                    Ordering::Release,
                );
                node.ring_fd.store(ring_fd.as_raw_fd(), Ordering::Release);
            }
        }

        /// Clears registered `io_uring` wakeup handles prior to ring teardown.
        pub fn unbind_uring_wakeup(&self) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.ring_fd.store(-1, Ordering::Release);
                node.remote_wake.store(ptr::null_mut(), Ordering::Release);
            }
        }
    }

    impl<'a, M: Send + 'a> SmpLocal<'_, '_, 'a, M> {
        /// Stage-4 flush variant staging in-ring `IORING_OP_MSG_RING` SQEs onto `ring` for
        /// `SLEEPING` peers.
        #[inline]
        #[allow(clippy::cast_possible_truncation)]
        pub fn flush_staged_with_ring(self, ring: &mut LinuxUring<'_>) -> usize {
            let Some(my_node) = self.mesh.shards.get(self.shard.as_usize()) else {
                return 0;
            };

            let mut dirty = my_node.dirty_outbound.replace(0);
            if dirty == 0 {
                return 0;
            }

            let mut committed_msgs = 0usize;
            while dirty != 0 {
                let dst_idx = dirty.trailing_zeros() as u16;
                dirty &= dirty - 1;
                committed_msgs = committed_msgs.wrapping_add(self.commit_peer_with_wake(
                    ShardId::new(dst_idx),
                    |mesh, dst| {
                        mesh.wake_shard_via_ring(dst, ring);
                    },
                ));
            }

            committed_msgs
        }
    }

    /// Stage 2 / Stage 4 / Stage 5 hooks binding an [`SmpEndpoint`] to a [`crate::UringReactor`].
    pub trait SmpReactorHooks {
        fn poll_inbound(&self) -> usize;
        fn flush_outbound(&self, ring: &mut LinuxUring<'_>) -> usize;
        fn has_pending_work(&self) -> bool;
        fn is_shutdown(&self) -> bool;
        fn on_msg_ring_error(&self, dst: ShardId);
        fn prepare_sleep(&self) -> SleepDecision;
        fn finish_sleep(&self);
        fn attach(&self);
        fn detach(&self);
    }

    impl<'a, M: Send + 'a> SmpReactorHooks for SmpEndpoint<'_, 'a, M> {
        #[inline]
        fn poll_inbound(&self) -> usize {
            self.local().poll_inbound_waiters()
        }

        #[inline]
        fn flush_outbound(&self, ring: &mut LinuxUring<'_>) -> usize {
            self.local().flush_staged_with_ring(ring)
        }

        #[inline]
        fn has_pending_work(&self) -> bool {
            self.local().has_unflushed_or_inbound()
        }

        #[inline]
        fn is_shutdown(&self) -> bool {
            self.mesh.is_shutdown_requested()
        }

        #[inline]
        fn on_msg_ring_error(&self, dst: ShardId) {
            self.mesh.fallback_wake_peer(dst);
        }

        #[inline]
        fn prepare_sleep(&self) -> SleepDecision {
            self.local().prepare_sleep()
        }

        #[inline]
        fn finish_sleep(&self) {
            self.local().finish_sleep();
        }

        #[inline]
        fn attach(&self) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.auto_flush_bound.store(true, Ordering::Release);
            }
        }

        #[inline]
        fn detach(&self) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.auto_flush_bound.store(false, Ordering::Release);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use smp_linux::SmpReactorHooks;

#[cfg(target_vendor = "apple")]
mod smp_darwin {
    use core::ptr;
    use core::sync::atomic::Ordering;

    use crate::kqueue_reactor::KqueueRemoteWake;
    use crate::sync::smp::{SleepDecision, SmpEndpoint};

    impl<'a, M: Send + 'a> SmpEndpoint<'_, 'a, M> {
        /// Registers this shard's `KqueueRemoteWake` so sleeping peers wake via `EVFILT_USER`.
        pub fn bind_kqueue_wakeup(&self, remote_wake: &'a KqueueRemoteWake) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.remote_wake.store(
                    ptr::from_ref(remote_wake).cast::<()>().cast_mut(),
                    Ordering::Release,
                );
            }
        }

        /// Clears registered `kqueue` wakeup handles prior to reactor teardown.
        pub fn unbind_kqueue_wakeup(&self) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.remote_wake.store(ptr::null_mut(), Ordering::Release);
            }
        }
    }

    /// Stage 2 / Stage 4 / Stage 5 hooks binding an [`SmpEndpoint`] to a [`crate::KqueueReactor`].
    pub trait SmpReactorHooks {
        fn poll_inbound(&self) -> usize;
        fn flush_outbound(&self) -> usize;
        fn has_pending_work(&self) -> bool;
        fn is_shutdown(&self) -> bool;
        fn prepare_sleep(&self) -> SleepDecision;
        fn finish_sleep(&self);
        fn attach(&self);
        fn detach(&self);
    }

    impl<'a, M: Send + 'a> SmpReactorHooks for SmpEndpoint<'_, 'a, M> {
        #[inline]
        fn poll_inbound(&self) -> usize {
            self.local().poll_inbound_waiters()
        }

        #[inline]
        fn flush_outbound(&self) -> usize {
            self.local().flush_staged()
        }

        #[inline]
        fn has_pending_work(&self) -> bool {
            self.local().has_unflushed_or_inbound()
        }

        #[inline]
        fn is_shutdown(&self) -> bool {
            self.mesh.is_shutdown_requested()
        }

        #[inline]
        fn prepare_sleep(&self) -> SleepDecision {
            self.local().prepare_sleep()
        }

        #[inline]
        fn finish_sleep(&self) {
            self.local().finish_sleep();
        }

        #[inline]
        fn attach(&self) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.auto_flush_bound.store(true, Ordering::Release);
            }
        }

        #[inline]
        fn detach(&self) {
            if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
                node.auto_flush_bound.store(false, Ordering::Release);
            }
        }
    }
}

#[cfg(target_vendor = "apple")]
pub use smp_darwin::SmpReactorHooks;

// =============================================================================
// ShardedRuntime Platform Hooks & Multi-Shard TCP Listener
// =============================================================================

#[cfg(target_os = "linux")]
pub struct LinuxSharedTcpListener {
    bound_addr: carbyne_net::SocketAddr,
    backlog: u32,
    fds: [core::sync::atomic::AtomicI32; carbyne_sys::topology::MAX_SHARDS],
}

#[cfg(target_os = "linux")]
impl core::fmt::Debug for LinuxSharedTcpListener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedTcpListener")
            .field("addr", &self.bound_addr)
            .field("backlog", &self.backlog)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxSharedTcpListener {
    fn drop(&mut self) {
        use carbyne_sys::os::linux::FromRawFd as _;
        use core::sync::atomic::Ordering;

        for slot in &self.fds {
            let raw = slot.swap(-1, Ordering::AcqRel);
            if raw >= 0 {
                let _ = carbyne_sys::os::fs::close(Fd::from_raw_fd(raw));
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl LinuxSharedTcpListener {
    /// Binds a `SO_REUSEPORT` TCP listener on `addr` (`backlog`), resolving ephemeral port `0`
    /// once so all shards share the exact same bound address.
    pub fn bind(addr: carbyne_net::SocketAddr, backlog: u32) -> Result<Self, OsError> {
        use carbyne_sys::os::linux::AsRawFd as _;
        use core::sync::atomic::{AtomicI32, Ordering};

        let (cap, bound_addr) = carbyne_io::bind_tcp_listener(addr, backlog, true)?;
        let RawIoHandle::OsFd(fd0) = cap.into_raw() else {
            return Err(OsError::bad_handle());
        };

        let fds = [const { AtomicI32::new(-1) }; carbyne_sys::topology::MAX_SHARDS];
        if let Some(slot0) = fds.first() {
            slot0.store(fd0.as_raw_fd(), Ordering::Release);
        }

        Ok(Self {
            bound_addr,
            backlog,
            fds,
        })
    }

    #[must_use]
    #[inline]
    pub const fn with_accept_batch(self, _batch: u32) -> Self {
        self
    }

    #[must_use]
    #[inline]
    pub const fn local_addr(&self) -> carbyne_net::SocketAddr {
        self.bound_addr
    }

    pub(crate) fn attach_shard(
        &self,
        shard_id: carbyne_io::ShardId,
    ) -> Result<carbyne_io::TcpListenerCap, OsError> {
        use carbyne_sys::os::linux::{AsRawFd as _, FromRawFd as _};
        use core::sync::atomic::Ordering;

        let idx = shard_id.as_usize();
        let slot = self.fds.get(idx).ok_or_else(OsError::invalid_input)?;
        let existing = slot.load(Ordering::Acquire);
        if existing >= 0 {
            return Ok(carbyne_io::TcpListenerCap::from_raw(RawIoHandle::OsFd(
                Fd::from_raw_fd(existing),
            )));
        }

        let (cap, _) = carbyne_io::bind_tcp_listener(self.bound_addr, self.backlog, true)?;
        let RawIoHandle::OsFd(fd) = cap.into_raw() else {
            return Err(OsError::bad_handle());
        };

        if slot
            .compare_exchange(-1, fd.as_raw_fd(), Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = carbyne_sys::os::fs::close(fd);
            let cur = slot.load(Ordering::Acquire);
            return Ok(carbyne_io::TcpListenerCap::from_raw(RawIoHandle::OsFd(
                Fd::from_raw_fd(cur),
            )));
        }

        Ok(carbyne_io::TcpListenerCap::from_raw(RawIoHandle::OsFd(fd)))
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShardedPlatformConfig {
    pub(crate) pin_threads: bool,
    pub(crate) mask_signals: bool,
}

#[cfg(target_os = "linux")]
impl ShardedPlatformConfig {
    pub(crate) const fn default_cfg() -> Self {
        Self {
            pin_threads: true,
            mask_signals: true,
        }
    }
}

#[cfg(target_os = "linux")]
impl ShardedConfig {
    /// Controls whether Linux shard threads are pinned to physical cores via `sched_setaffinity`.
    #[must_use]
    #[inline]
    pub const fn with_pinning(mut self, pin: bool) -> Self {
        self.platform.pin_threads = pin;
        self
    }

    /// Controls whether Linux shard threads mask async POSIX signals during execution.
    #[must_use]
    #[inline]
    pub const fn with_mask_signals(mut self, mask: bool) -> Self {
        self.platform.mask_signals = mask;
        self
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct CallerRuntimeGuard {
    saved_affinity: Option<CpuSet>,
    saved_sigmask: Option<carbyne_sys::os::linux::SigSet>,
}

#[cfg(target_os = "linux")]
impl Drop for CallerRuntimeGuard {
    fn drop(&mut self) {
        if let Some(mask) = &self.saved_affinity {
            let _ = carbyne_sys::os::linux::set_thread_affinity(mask);
        }

        if let Some(sig) = self.saved_sigmask {
            let _ = carbyne_sys::os::linux::restore_sigmask(sig);
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn enter_caller_runtime_guard(
    cfg: &ShardedPlatformConfig,
    mask_signals: bool,
) -> Result<CallerRuntimeGuard, OsError> {
    let saved_affinity = if cfg.pin_threads {
        carbyne_sys::os::linux::get_thread_affinity().ok()
    } else {
        None
    };

    let saved_sigmask = if mask_signals && cfg.mask_signals {
        Some(carbyne_sys::os::linux::mask_async_signals()?)
    } else {
        None
    };

    Ok(CallerRuntimeGuard {
        saved_affinity,
        saved_sigmask,
    })
}

#[cfg(target_os = "linux")]
#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn apply_shard_affinity(
    cfg: &ShardedPlatformConfig,
    core: &carbyne_sys::topology::CoreInfo,
) -> Result<(), OsError> {
    if cfg.pin_threads {
        carbyne_sys::os::linux::set_thread_affinity(&core.cpuset())?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn shard_thread_config(
    cfg: &ShardedPlatformConfig,
    core: &carbyne_sys::topology::CoreInfo,
) -> thread::ThreadConfig {
    if cfg.pin_threads {
        thread::ThreadConfig::new().with_affinity(core.cpuset(), false)
    } else {
        thread::ThreadConfig::new()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn bind_reactor_smp_wakeup<'a, M: Send + 'a>(
    endpoint: &crate::sync::smp::SmpEndpoint<'_, 'a, M>,
    reactor: &OsReactor<'a>,
) {
    endpoint.bind_uring_wakeup(reactor.raw_ring_fd(), reactor.ring().remote_wake_handle());
}

#[cfg(target_os = "linux")]
pub(crate) fn unbind_reactor_smp_wakeup<'a, M: Send + 'a>(
    endpoint: &crate::sync::smp::SmpEndpoint<'_, 'a, M>,
) {
    endpoint.unbind_uring_wakeup();
}

#[cfg(target_os = "linux")]
pub(crate) fn attach_shared_tcp_listener<'a>(
    _reactor: &mut OsReactor<'a>,
    shard_id: carbyne_io::ShardId,
    shared: &'a SharedTcpListener,
) -> Result<carbyne_io::TcpListenerCap, OsError> {
    shared.attach_shard(shard_id)
}

#[cfg(target_os = "linux")]
pub(crate) const fn detach_shared_tcp_listeners(_reactor: &mut OsReactor<'_>) {}

#[cfg(target_vendor = "apple")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShardedPlatformConfig;

#[cfg(target_vendor = "apple")]
impl ShardedPlatformConfig {
    pub(crate) const fn default_cfg() -> Self {
        Self
    }
}

#[cfg(target_vendor = "apple")]
pub(crate) struct CallerRuntimeGuard;

#[cfg(target_vendor = "apple")]
#[allow(clippy::unnecessary_wraps, clippy::trivially_copy_pass_by_ref)]
pub(crate) const fn enter_caller_runtime_guard(
    _cfg: &ShardedPlatformConfig,
    _mask_signals: bool,
) -> Result<CallerRuntimeGuard, OsError> {
    Ok(CallerRuntimeGuard)
}

#[cfg(target_vendor = "apple")]
#[allow(clippy::unnecessary_wraps, clippy::trivially_copy_pass_by_ref)]
pub(crate) const fn apply_shard_affinity(
    _cfg: &ShardedPlatformConfig,
    _core: &carbyne_sys::topology::CoreInfo,
) -> Result<(), OsError> {
    Ok(())
}

#[cfg(target_vendor = "apple")]
#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) const fn shard_thread_config(
    _cfg: &ShardedPlatformConfig,
    _core: &carbyne_sys::topology::CoreInfo,
) -> thread::ThreadConfig {
    thread::ThreadConfig::new()
}

#[cfg(target_vendor = "apple")]
pub(crate) fn bind_reactor_smp_wakeup<'a, M: Send + 'a>(
    endpoint: &crate::sync::smp::SmpEndpoint<'_, 'a, M>,
    reactor: &OsReactor<'a>,
) {
    endpoint.bind_kqueue_wakeup(reactor.remote_wake_handle());
}

#[cfg(target_vendor = "apple")]
pub(crate) fn unbind_reactor_smp_wakeup<'a, M: Send + 'a>(
    endpoint: &crate::sync::smp::SmpEndpoint<'_, 'a, M>,
) {
    endpoint.unbind_kqueue_wakeup();
}

#[cfg(target_vendor = "apple")]
pub(crate) fn attach_shared_tcp_listener<'a>(
    reactor: &mut OsReactor<'a>,
    _shard_id: carbyne_io::ShardId,
    shared: &'a SharedTcpListener,
) -> Result<carbyne_io::TcpListenerCap, OsError> {
    reactor.attach_shared_tcp_listener(shared)
}

#[cfg(target_vendor = "apple")]
pub(crate) fn detach_shared_tcp_listeners(reactor: &mut OsReactor<'_>) {
    reactor.detach_shared_tcp_listeners();
}

// =============================================================================
// Signal Decoding & Linux signalfd Extensions
// =============================================================================

#[inline]
pub(crate) const fn decode_os_signal_record(
    raw: &[u8; carbyne_sys::signal::SIGNAL_WIRE_BYTES],
) -> Option<SignalInfo> {
    #[cfg(target_os = "linux")]
    {
        match carbyne_sys::os::linux::LinuxSignalInfo::decode_raw(raw) {
            Some(li) => Some(SignalInfo { signal: li.signal }),
            None => None,
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = raw;
        None
    }
}

#[cfg(all(target_os = "linux", not(feature = "hosted")))]
pub mod signal_ext {
    use carbyne_io::RawIoHandle;
    use carbyne_sys::os::linux::{
        SigSet, block_signals, current_pid, current_tid, restore_sigmask, send_signal_pid,
        send_signal_thread, signal_to_linux_signo, signalfd_open_or_update, sigset_from_signal_set,
    };
    use carbyne_sys::signal::{SIGNAL_WIRE_BYTES, Signal, SignalInfo};
    use carbyne_sys::{ErrorKind, OsError};

    use super::__sim_signal::{SignalCap, SignalSet};

    impl SignalCap {
        /// Masks `mask` on the calling thread (`rt_sigprocmask(SIG_BLOCK)`) and opens a
        /// non-blocking `O_CLOEXEC` `signalfd`, returning `(SignalCap, previous_sigmask)`.
        pub fn open_masked(mask: SignalSet) -> Result<(Self, SigSet), OsError> {
            if mask.is_empty() {
                return Err(OsError::invalid_input());
            }

            let raw_mask = sigset_from_signal_set(mask.as_sys_set());
            let prev = block_signals(raw_mask)?;
            match signalfd_open_or_update(None, raw_mask) {
                Ok(fd) => Ok((Self::from_raw(RawIoHandle::OsFd(fd), mask), prev)),
                Err(err) => {
                    let _ = restore_sigmask(prev);
                    Err(err)
                }
            }
        }

        /// Updates the watched [`SignalSet`] on an existing OS `SignalCap`.
        pub fn reconfigure(&mut self, new_mask: SignalSet) -> Result<(), OsError> {
            if new_mask.is_empty() {
                return Err(OsError::invalid_input());
            }

            let RawIoHandle::OsFd(fd) = self.handle else {
                return Err(OsError::unsupported());
            };

            let raw_mask = sigset_from_signal_set(new_mask.as_sys_set());
            let prev = block_signals(raw_mask)?;
            if let Err(err) = signalfd_open_or_update(Some(fd), raw_mask) {
                let _ = restore_sigmask(prev);
                return Err(err);
            }

            self.mask = new_mask;
            Ok(())
        }

        /// Synchronously drains up to `out.len()` already-pending signals without blocking.
        pub fn try_recv_batch(&self, out: &mut [SignalInfo]) -> Result<usize, OsError> {
            if out.is_empty() {
                return Ok(0);
            }

            let RawIoHandle::OsFd(fd) = self.handle else {
                return Err(OsError::unsupported());
            };

            let mut raw_buf = [0u8; SIGNAL_WIRE_BYTES * 8];
            let mut total = 0usize;
            while total < out.len() {
                let rem_slots = (out.len() - total).min(8);
                let req_bytes = rem_slots * SIGNAL_WIRE_BYTES;
                let Some(win) = raw_buf.get_mut(..req_bytes) else {
                    break;
                };

                match carbyne_sys::os::fs::read(fd, win) {
                    Ok(n) if n >= SIGNAL_WIRE_BYTES => {
                        if let (Some(src), Some(dst)) = (win.get(..n), out.get_mut(total..)) {
                            let decoded = Self::decode_batch(src, dst);
                            total += decoded;
                        }

                        if n < req_bytes {
                            break;
                        }
                    }
                    Ok(_) => break,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }

            Ok(total)
        }
    }

    /// Sends `sig` to the calling thread (`tgkill(getpid(), gettid(), sig)`).
    #[inline]
    pub fn send_signal_to_calling_thread(sig: Signal) -> Result<(), OsError> {
        send_signal_thread(current_pid(), current_tid(), signal_to_linux_signo(sig))
    }

    /// Sends `sig` to process `pid` (`kill(pid, sig)`).
    #[inline]
    pub fn send_signal_to_pid(pid: u32, sig: Signal) -> Result<(), OsError> {
        send_signal_pid(pid, signal_to_linux_signo(sig))
    }
}

#[allow(clippy::missing_const_for_fn)]
pub(crate) fn release_signal_cap_dispositions(mask: __sim_signal::SignalSet) {
    #[cfg(all(target_os = "macos", not(feature = "hosted")))]
    {
        use carbyne_sys::os::darwin::release_signal_ignore;
        use carbyne_sys::signal::Signal;

        for &sig in Signal::ALL {
            if mask.contains(sig) && sig != Signal::SIGCHLD {
                let _ = release_signal_ignore(sig);
            }
        }
    }
    #[cfg(not(all(target_os = "macos", not(feature = "hosted"))))]
    {
        let _ = mask;
    }
}

#[cfg(all(target_os = "macos", not(feature = "hosted")))]
fn drain_pending_signals_into_buf(
    cap: &__sim_signal::SignalCap,
    buf: &mut carbyne_io::IoBuf<'_>,
    max_records: usize,
) -> usize {
    use carbyne_sys::os::darwin::signal_from_darwin_signo;
    use carbyne_sys::signal::{SIGNAL_WIRE_BYTES, SignalInfo};

    buf.clear();
    let mut written = 0usize;
    let mut records = 0usize;
    for (signo, cell) in cap.pending_counts.iter().enumerate() {
        if records >= max_records {
            break;
        }
        let avail = cell.get();
        if avail == 0 {
            continue;
        }
        let Ok(signo_i32) = i32::try_from(signo) else {
            cell.set(0);
            continue;
        };
        let Some(sig) = signal_from_darwin_signo(signo_i32) else {
            cell.set(0);
            continue;
        };
        let want = (avail as usize).min(max_records.saturating_sub(records));
        let wire = SignalInfo::new(sig).encode_wire();
        let mut emitted = 0u32;
        for _ in 0..want {
            if buf.put_slice(&wire).is_err() {
                break;
            }
            written += SIGNAL_WIRE_BYTES;
            records += 1;
            emitted = emitted.saturating_add(1);
        }
        cell.set(avail.saturating_sub(emitted));
    }
    written
}

#[cfg(all(target_os = "macos", not(feature = "hosted")))]
fn accumulate_kevent_signals(
    cap: &__sim_signal::SignalCap,
    evs: &[carbyne_sys::os::darwin::Kevent64],
) {
    use carbyne_sys::os::darwin::EVFILT_SIGNAL;

    for ev in evs {
        if ev.filter != EVFILT_SIGNAL {
            continue;
        }
        let Ok(signo) = usize::try_from(ev.ident) else {
            continue;
        };
        if let Some(cell) = cap.pending_counts.get(signo) {
            let deliveries = u32::try_from(ev.data.max(1)).unwrap_or(u32::MAX);
            cell.set(cell.get().saturating_add(deliveries));
        }
    }
}

#[allow(clippy::future_not_send, unused_mut)]
pub(crate) async fn read_signal_stream<'a>(
    cap: &__sim_signal::SignalCap,
    ctx: ShardCtx<'a>,
    mut buf: carbyne_io::IoBuf<'a>,
    max_bytes: usize,
    deadline: Option<Deadline>,
) -> (Result<usize, OsError>, carbyne_io::IoBuf<'a>) {
    let handle = cap.handle;
    #[cfg(all(target_os = "macos", not(feature = "hosted")))]
    if let RawIoHandle::OsFd(sig_kq) = handle {
        use carbyne_io::Interest;
        use carbyne_sys::os::darwin::{Kevent64, kevent64};
        use carbyne_sys::signal::SIGNAL_WIRE_BYTES;

        let max_records = (max_bytes / SIGNAL_WIRE_BYTES).max(1);
        let mut evs = [Kevent64::default(); 16];

        loop {
            let buffered = drain_pending_signals_into_buf(cap, &mut buf, max_records);
            if buffered >= SIGNAL_WIRE_BYTES {
                return (Ok(buffered), buf);
            }

            match kevent64(sig_kq, &[], &mut evs, true, None) {
                Ok(n) if n > 0 => {
                    accumulate_kevent_signals(cap, evs.get(..n).unwrap_or(&[]));
                    let written = drain_pending_signals_into_buf(cap, &mut buf, max_records);
                    if written >= SIGNAL_WIRE_BYTES {
                        return (Ok(written), buf);
                    }
                }
                Ok(_) => {}
                Err(err) => return (Err(err), buf),
            }

            if let Err(err) = ctx.poll_ready(handle, Interest::READABLE, deadline).await {
                return (Err(err), buf);
            }
        }
    }

    ctx.read_stream(handle, buf, max_bytes, deadline).await
}

#[cfg(all(target_os = "macos", not(feature = "hosted")))]
pub mod signal_ext {
    use carbyne_io::RawIoHandle;
    use carbyne_sys::os::darwin::{
        EV_ADD, EV_DELETE, EV_ENABLE, EVFILT_SIGNAL, Kevent64, acquire_signal_ignore, kevent64,
        kqueue, release_signal_ignore, signal_from_darwin_signo, signal_to_darwin_signo,
    };
    use carbyne_sys::os::fs::close;
    use carbyne_sys::signal::{Signal, SignalInfo};
    use carbyne_sys::{ErrorKind, OsError};

    use super::__sim_signal::{SignalCap, SignalSet};
    use super::accumulate_kevent_signals;

    /// Guard token returned by [`SignalCap::open_masked`] on Darwin.
    ///
    /// Signal dispositions are refcounted per signal across all live `SignalCap` instances and
    /// restored automatically with their full original `struct sigaction` when the last watcher
    /// closes; [`Self::restore`] is kept as an idempotent API compatibility no-op.
    #[derive(Debug, Clone, Copy)]
    pub struct SavedDispositions;

    impl SavedDispositions {
        /// Idempotent compatibility method; dispositions are refcounted and restored on `SignalCap` drop.
        pub const fn restore(&self) -> Result<(), OsError> {
            Ok(())
        }
    }

    impl SignalCap {
        /// Registers `EVFILT_SIGNAL` knotes first and then acquires refcounted `SIG_IGN`
        /// dispositions for watched non-`SIGCHLD` signals (keeping `SIGCHLD = SIG_DFL` so
        /// `waitpid` never fails with `ECHILD`, E10–E11).
        pub fn open_masked(mask: SignalSet) -> Result<(Self, SavedDispositions), OsError> {
            if mask.is_empty() {
                return Err(OsError::invalid_input());
            }

            let sig_kq = kqueue()?;
            let mut changes = [Kevent64::default(); 29];
            let mut n_changes = 0usize;

            for &sig in Signal::ALL {
                if !mask.contains(sig) {
                    continue;
                }
                if let Some(ch) = changes.get_mut(n_changes) {
                    let signo = signal_to_darwin_signo(sig);
                    *ch = Kevent64 {
                        ident: u64::from(signo.cast_unsigned()),
                        filter: EVFILT_SIGNAL,
                        flags: EV_ADD | EV_ENABLE,
                        fflags: 0,
                        data: 0,
                        udata: 0,
                        ext: [0; 2],
                    };
                    n_changes += 1;
                }
            }

            // Register EVFILT_SIGNAL knotes BEFORE installing SIG_IGN so signals arriving in the
            // setup window are recorded by kqueue rather than silently discarded.
            if let Err(err) = kevent64(
                sig_kq,
                changes.get(..n_changes).unwrap_or(&[]),
                &mut [],
                true,
                None,
            ) {
                let _ = close(sig_kq);
                return Err(err);
            }

            let mut acquired = [Signal::SIGINT; 29];
            let mut n_acquired = 0usize;
            for &sig in Signal::ALL {
                if !mask.contains(sig) || sig == Signal::SIGCHLD {
                    continue;
                }
                match acquire_signal_ignore(sig) {
                    Ok(()) => {
                        if let Some(slot) = acquired.get_mut(n_acquired) {
                            *slot = sig;
                            n_acquired += 1;
                        }
                    }
                    Err(err) => {
                        for &prev in acquired.get(..n_acquired).unwrap_or(&[]) {
                            let _ = release_signal_ignore(prev);
                        }
                        let _ = close(sig_kq);
                        return Err(err);
                    }
                }
            }

            Ok((
                Self::from_owned_os(RawIoHandle::OsFd(sig_kq), mask),
                SavedDispositions,
            ))
        }

        /// Updates the watched [`SignalSet`] on an existing Darwin `SignalCap`.
        #[allow(clippy::too_many_lines)]
        pub fn reconfigure(&mut self, new_mask: SignalSet) -> Result<(), OsError> {
            if new_mask.is_empty() {
                return Err(OsError::invalid_input());
            }

            let RawIoHandle::OsFd(sig_kq) = self.handle else {
                return Err(OsError::unsupported());
            };

            let mut add_changes = [Kevent64::default(); 29];
            let mut n_add = 0usize;
            let mut del_changes = [Kevent64::default(); 29];
            let mut n_del = 0usize;

            for &sig in Signal::ALL {
                let was = self.mask.contains(sig);
                let now = new_mask.contains(sig);
                if was == now {
                    continue;
                }
                let signo = signal_to_darwin_signo(sig);
                if now {
                    if let Some(ch) = add_changes.get_mut(n_add) {
                        *ch = Kevent64 {
                            ident: u64::from(signo.cast_unsigned()),
                            filter: EVFILT_SIGNAL,
                            flags: EV_ADD | EV_ENABLE,
                            fflags: 0,
                            data: 0,
                            udata: 0,
                            ext: [0; 2],
                        };
                        n_add += 1;
                    }
                } else if let Some(ch) = del_changes.get_mut(n_del) {
                    *ch = Kevent64 {
                        ident: u64::from(signo.cast_unsigned()),
                        filter: EVFILT_SIGNAL,
                        flags: EV_DELETE,
                        fflags: 0,
                        data: 0,
                        udata: 0,
                        ext: [0; 2],
                    };
                    n_del += 1;
                }
            }

            if n_add > 0 {
                let _ = kevent64(
                    sig_kq,
                    add_changes.get(..n_add).unwrap_or(&[]),
                    &mut [],
                    true,
                    None,
                )?;
            }

            if self.owns_dispositions {
                let mut added_sigs = [Signal::SIGINT; 29];
                let mut n_added_sigs = 0usize;
                for &sig in Signal::ALL {
                    if !self.mask.contains(sig) && new_mask.contains(sig) && sig != Signal::SIGCHLD
                    {
                        if let Err(err) = acquire_signal_ignore(sig) {
                            for &prev in added_sigs.get(..n_added_sigs).unwrap_or(&[]) {
                                let _ = release_signal_ignore(prev);
                            }
                            for ch in add_changes.iter_mut().take(n_add) {
                                ch.flags = EV_DELETE;
                            }
                            if n_add > 0 {
                                let _ = kevent64(
                                    sig_kq,
                                    add_changes.get(..n_add).unwrap_or(&[]),
                                    &mut [],
                                    true,
                                    None,
                                );
                            }
                            return Err(err);
                        }
                        if let Some(slot) = added_sigs.get_mut(n_added_sigs) {
                            *slot = sig;
                            n_added_sigs += 1;
                        }
                    }
                }
            }

            if n_del > 0 {
                let _ = kevent64(
                    sig_kq,
                    del_changes.get(..n_del).unwrap_or(&[]),
                    &mut [],
                    true,
                    None,
                );
            }
            for &sig in Signal::ALL {
                if self.mask.contains(sig) && !new_mask.contains(sig) {
                    if let Ok(idx) = usize::try_from(signal_to_darwin_signo(sig))
                        && let Some(cell) = self.pending_counts.get(idx)
                    {
                        cell.set(0);
                    }
                    if self.owns_dispositions && sig != Signal::SIGCHLD {
                        let _ = release_signal_ignore(sig);
                    }
                }
            }

            self.mask = new_mask;
            Ok(())
        }

        /// Synchronously drains up to `out.len()` already-pending signals without blocking.
        pub fn try_recv_batch(&self, out: &mut [SignalInfo]) -> Result<usize, OsError> {
            if out.is_empty() {
                return Ok(0);
            }

            let RawIoHandle::OsFd(sig_kq) = self.handle else {
                return Err(OsError::unsupported());
            };

            let mut evs = [Kevent64::default(); 16];
            let mut total = 0usize;
            while total < out.len() {
                let mut drained_any = false;
                for (signo, cell) in self.pending_counts.iter().enumerate() {
                    if total >= out.len() {
                        break;
                    }
                    let avail = cell.get();
                    if avail == 0 {
                        continue;
                    }
                    let Ok(signo_i32) = i32::try_from(signo) else {
                        cell.set(0);
                        continue;
                    };
                    let Some(sig) = signal_from_darwin_signo(signo_i32) else {
                        cell.set(0);
                        continue;
                    };
                    let want = (avail as usize).min(out.len().saturating_sub(total));
                    let mut emitted = 0u32;
                    for _ in 0..want {
                        if let Some(dst) = out.get_mut(total) {
                            *dst = SignalInfo::new(sig);
                            total += 1;
                            emitted = emitted.saturating_add(1);
                            drained_any = true;
                        }
                    }
                    cell.set(avail.saturating_sub(emitted));
                }

                if total >= out.len() {
                    break;
                }

                let n = match kevent64(sig_kq, &[], &mut evs, true, None) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                };

                accumulate_kevent_signals(self, evs.get(..n).unwrap_or(&[]));
                if !drained_any && n == 0 {
                    break;
                }
            }

            Ok(total)
        }
    }

    /// Sends `sig` to the calling process (`kill(getpid(), sig)`).
    #[inline]
    pub fn send_signal_to_calling_thread(sig: Signal) -> Result<(), OsError> {
        carbyne_sys::os::signal::send_to_self(sig)
    }

    /// Sends `sig` to process `pid` (`kill(pid, sig)`).
    #[inline]
    pub fn send_signal_to_pid(pid: u32, sig: Signal) -> Result<(), OsError> {
        carbyne_sys::os::signal::send_to_process(pid, sig)
    }
}

#[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(feature = "hosted"))))]
pub mod signal_ext {}

// =============================================================================
// Child Process OS Hooks (Linux pidfd/execveat & Darwin posix_spawn/EVFILT_PROC)
// =============================================================================

#[inline]
#[allow(clippy::missing_const_for_fn)]
pub(crate) fn drop_os_child_pid(pid: u32, reaped: &mut bool, has_status: bool) {
    #[cfg(target_os = "macos")]
    if !*reaped && !has_status {
        *reaped = true;
        let _ = carbyne_sys::os::darwin::waitpid_child(pid, true);
    }

    #[cfg(not(target_os = "macos"))]
    let _ = (pid, reaped, has_status);
}

#[allow(clippy::future_not_send, clippy::unused_async)]
pub(crate) async fn wait_os_pid(
    pid: u32,
    reaped: &mut bool,
    ctx: ShardCtx<'_>,
    deadline: Option<Deadline>,
) -> Result<ExitStatus, OsError> {
    #[cfg(target_os = "macos")]
    {
        if *reaped {
            return Err(OsError::from_carbyne(carbyne_sys::ErrorKind::NotFound));
        }

        loop {
            *reaped = true;
            match carbyne_sys::os::darwin::waitpid_child(pid, true) {
                Ok(Some(sys_st)) => return Ok(darwin_exit_status_from_sys(sys_st)),
                Ok(None) => {
                    *reaped = false;
                }
                Err(err) => return Err(err),
            }

            let _ = ctx.wait_pid(pid, deadline).await?;

            *reaped = true;
            match carbyne_sys::os::darwin::waitpid_child(pid, true) {
                Ok(Some(sys_st)) => return Ok(darwin_exit_status_from_sys(sys_st)),
                Ok(None) => {
                    // `NOTE_EXIT` fired; finish reaping if kernel exit teardown is in progress.
                    match carbyne_sys::os::darwin::waitpid_child(pid, false) {
                        Ok(Some(sys_st)) => return Ok(darwin_exit_status_from_sys(sys_st)),
                        Ok(None) => *reaped = false,
                        Err(err) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, reaped, ctx, deadline);
        Err(OsError::unsupported())
    }
}

#[cfg(target_os = "macos")]
const fn darwin_exit_status_from_sys(raw: carbyne_sys::process::ChildExitStatus) -> ExitStatus {
    match raw {
        carbyne_sys::process::ChildExitStatus::Exited(c) => ExitStatus::Exited(c),
        carbyne_sys::process::ChildExitStatus::Signaled(s) => {
            if let Some(sig) = carbyne_sys::os::darwin::signal_from_darwin_signo(s) {
                ExitStatus::Signaled(sig)
            } else {
                ExitStatus::Signaled(carbyne_sys::signal::Signal::SIGTERM)
            }
        }
    }
}

#[inline]
pub(crate) fn drop_os_child_fd(fd: Fd, already_reaped: bool) {
    #[cfg(target_os = "linux")]
    if !already_reaped {
        let _ = carbyne_sys::os::linux::waitid_pidfd(fd, true);
    }

    #[cfg(not(target_os = "linux"))]
    let _ = already_reaped;

    let _ = carbyne_sys::os::fs::close(fd);
}

#[allow(clippy::future_not_send, clippy::unused_async)]
pub(crate) async fn wait_os_child(
    fd: Fd,
    ctx: ShardCtx<'_>,
    deadline: Option<Deadline>,
) -> Result<ExitStatus, OsError> {
    #[cfg(target_os = "linux")]
    {
        use carbyne_io::Interest;
        loop {
            if let Some(sys_st) = carbyne_sys::os::linux::waitid_pidfd(fd, true)? {
                return Ok(exit_status_from_sys(sys_st));
            }

            let _ = ctx
                .poll_ready(RawIoHandle::OsFd(fd), Interest::READABLE, deadline)
                .await?;
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, ctx, deadline);
        Err(OsError::unsupported())
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::cast_sign_loss)]
const fn exit_status_from_sys(raw: carbyne_sys::process::ChildExitStatus) -> ExitStatus {
    match raw {
        carbyne_sys::process::ChildExitStatus::Exited(c) => ExitStatus::Exited(c),
        carbyne_sys::process::ChildExitStatus::Signaled(s) => {
            if s > 0
                && let Some(sig) = carbyne_sys::os::linux::signal_from_linux_signo(s as u32)
            {
                ExitStatus::Signaled(sig)
            } else {
                ExitStatus::Signaled(carbyne_sys::signal::Signal::SIGTERM)
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod process_linux {
    use core::future::Future;

    use carbyne_alloc::Arena;
    use carbyne_io::{IoBuf, RawIoHandle};
    use carbyne_sys::os::linux::{
        AsRawFd as _, CStrPtr, RawProcessSpawnSpec, pidfd_send_signal, signal_to_linux_signo,
        sigset_from_signal_set, spawn_execveat_pidfd, waitid_pidfd,
    };
    use carbyne_sys::{ErrorKind, Fd, OsError};
    use carbyne_time::Deadline;

    use super::__sim_ipc::process::{
        ChildProcess, ExecutableSpec, ExitStatus, PipeReadCap, PipeWriteCap, ProcessCommand,
        SpawnError, SpawnedChild, StdioSpec, pipe_pair,
    };
    use super::__sim_ipc::signal::Signal;
    use super::exit_status_from_sys;
    use crate::ShardCtx;

    const AT_EMPTY_PATH: u32 = 0x1000;
    const AT_FDCWD_RAW: i32 = -100;

    type ChildStdioTriplet = (Option<Fd>, Option<Fd>, Option<Fd>);

    impl ProcessCommand<'_> {
        /// Spawns the child process using `scratch` to stage NUL-terminated `argv`/`envp` pointer
        /// arrays, waiting synchronously on the 2-byte `O_CLOEXEC` exec-status pipe.
        pub fn spawn_in(&self, scratch: &mut Arena<'_>) -> Result<SpawnedChild, SpawnError> {
            let (mut pending, err_rx) = self.launch_with_status_pipe(scratch)?;
            let mut code_buf = [0u8; 2];
            let mut got = 0usize;

            while got < 2 {
                let Some(dst) = code_buf.get_mut(got..) else {
                    break;
                };

                match carbyne_sys::os::fs::read(err_rx, dst) {
                    Ok(0) => break,
                    Ok(n) => got = got.saturating_add(n),
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) => {
                        let _ = carbyne_sys::os::fs::close(err_rx);
                        let _ = pending.child.send_signal(Signal::SIGKILL);
                        let _ = pending.child.reap_after_exec_failure_sync();
                        return Err(SpawnError::Os(err));
                    }
                }
            }

            let _ = carbyne_sys::os::fs::close(err_rx);
            if got >= 2 {
                let raw_err = u16::from_le_bytes(code_buf);
                let _ = pending.child.reap_after_exec_failure_sync();
                return Err(SpawnError::Os(OsError::from_linux(i32::from(raw_err))));
            }

            Ok(pending)
        }

        /// Spawns the child process and reads the 2-byte `O_CLOEXEC` `execveat` status pipe
        /// asynchronously via `ctx`.
        #[allow(clippy::future_not_send)]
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
                    if let Some(rx) = self.err_rx.take() {
                        let _ = carbyne_sys::os::fs::close(rx);
                    }

                    if let Some(mut p) = self.pending.take() {
                        let _ = p.child.send_signal(Signal::SIGKILL);
                        let _ = p.child.reap_after_exec_failure_sync();
                    }
                }
            }

            let launch_res = if buf.capacity() < 2 {
                Err(SpawnError::Os(OsError::invalid_input()))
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
                    return (Err(SpawnError::Os(OsError::bad_handle())), buf);
                };

                let (read_res, out_buf) = ctx
                    .read_stream(RawIoHandle::OsFd(rx_fd), buf, 2, deadline)
                    .await;
                if let Some(rx) = guard.err_rx.take() {
                    let _ = carbyne_sys::os::fs::close(rx);
                }

                let Some(mut pending) = guard.pending.take() else {
                    return (Err(SpawnError::Os(OsError::bad_handle())), out_buf);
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
                        (
                            Err(SpawnError::Os(OsError::from_linux(i32::from(raw_err)))),
                            out_buf,
                        )
                    }
                    Ok(_) => {
                        let _ = pending.child.send_signal(Signal::SIGKILL);
                        let _ = pending.child.wait(ctx, None).await;
                        (Err(SpawnError::Os(OsError::protocol())), out_buf)
                    }
                    Err(err) => {
                        let _ = pending.child.send_signal(Signal::SIGKILL);
                        let _ = pending.child.wait(ctx, None).await;
                        (Err(SpawnError::Os(err)), out_buf)
                    }
                }
            }
        }

        #[allow(clippy::too_many_lines)]
        fn launch_with_status_pipe(
            &self,
            scratch: &mut Arena<'_>,
        ) -> Result<(SpawnedChild, Fd), SpawnError> {
            let (exec_dfd, exec_path, exec_flags): (i32, &core::ffi::CStr, u32) =
                match self.executable {
                    ExecutableSpec::File(fcap) => {
                        let RawIoHandle::OsFd(fd) = fcap.raw_handle() else {
                            return Err(SpawnError::Os(OsError::bad_handle()));
                        };

                        (fd.as_raw_fd(), c"", AT_EMPTY_PATH)
                    }
                    ExecutableSpec::AtDir { dir, path } => {
                        let RawIoHandle::OsFd(dfd) = dir.raw_handle() else {
                            return Err(SpawnError::Os(OsError::bad_handle()));
                        };

                        let c_path = stage_cstr_in(scratch, path)?;
                        (dfd.as_raw_fd(), c_path, 0)
                    }
                    ExecutableSpec::Path(path) => {
                        let c_path = stage_cstr_in(scratch, path)?;
                        (AT_FDCWD_RAW, c_path, 0)
                    }
                };

            let cwd_fd = match self.current_dir {
                Some(d) => match d.raw_handle() {
                    RawIoHandle::OsFd(fd) => Some(fd),
                    _ => return Err(SpawnError::Os(OsError::bad_handle())),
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

            let envp_ptrs: &[CStrPtr<'_>] = if let Some(p_args) = self.inherit_from {
                let env_count = p_args.envs().len().saturating_add(self.envp.len());
                let extra_ptrs = if self.envp.is_empty() {
                    &[][..]
                } else {
                    let ep = stage_cstr_table_in(scratch, self.envp)?;
                    ep.get(..ep.len().saturating_sub(1)).unwrap_or(&[])
                };

                let ptrs = scratch.alloc_with(env_count + 1, |_| CStrPtr::NULL)?;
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
                        *slot = CStrPtr::from_cstr(c);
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
                    *term = CStrPtr::NULL;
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

            let setup_res = (|| -> Result<ChildStdioTriplet, OsError> {
                let need_null = matches!(self.stdin, StdioSpec::Null)
                    || matches!(self.stdout, StdioSpec::Null)
                    || matches!(self.stderr, StdioSpec::Null);
                if need_null {
                    dev_null_fd = Some(carbyne_sys::os::fs::open_dev_null()?);
                }

                let in_fd = match self.stdin {
                    StdioSpec::Inherit => None,
                    StdioSpec::Null => dev_null_fd,
                    StdioSpec::Fd(fd) => Some(fd),
                    StdioSpec::Piped => {
                        let (r, w) = pipe_pair()?;
                        let RawIoHandle::OsFd(r_fd) = r.raw_handle() else {
                            return Err(OsError::bad_handle());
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
                            return Err(OsError::bad_handle());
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
                            return Err(OsError::bad_handle());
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
                        let _ = carbyne_sys::os::fs::close(nfd);
                    }

                    return Err(SpawnError::Os(err));
                }
            };

            let raw_spec = RawProcessSpawnSpec {
                exec_dfd,
                exec_path,
                exec_flags,
                argv_ptrs,
                envp_ptrs,
                stdin_fd,
                stdout_fd,
                stderr_fd,
                cwd_fd,
                child_sigmask: sigset_from_signal_set(self.child_sigmask.as_sys_set()),
                pdeathsig: self.kill_on_parent_death.map(signal_to_linux_signo),
            };

            let spawn_res = spawn_execveat_pidfd(&raw_spec);

            drop(child_stdin_pipe);
            drop(child_stdout_pipe);
            drop(child_stderr_pipe);
            if let Some(nfd) = dev_null_fd {
                let _ = carbyne_sys::os::fs::close(nfd);
            }

            let (pid, pidfd, err_rx) = spawn_res?;
            Ok((
                SpawnedChild {
                    child: ChildProcess::from_raw(pid, RawIoHandle::OsFd(pidfd)),
                    stdin: parent_stdin,
                    stdout: parent_stdout,
                    stderr: parent_stderr,
                },
                err_rx,
            ))
        }
    }

    impl ChildProcess {
        /// Sends `sig` to this child via `pidfd_send_signal(2)`.
        pub fn send_signal(&self, sig: Signal) -> Result<(), OsError> {
            let RawIoHandle::OsFd(fd) = self.pidfd else {
                return Err(OsError::unsupported());
            };

            pidfd_send_signal(fd, signal_to_linux_signo(sig))
        }

        /// Polls non-blockingly (`waitid(P_PIDFD, ..., WNOHANG)`) whether the child has exited.
        pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, OsError> {
            if let Some(status) = self.reaped_status {
                return Ok(Some(status));
            }

            let RawIoHandle::OsFd(fd) = self.pidfd else {
                return Err(OsError::unsupported());
            };

            if let Some(sys_st) = waitid_pidfd(fd, true)? {
                let status = exit_status_from_sys(sys_st);
                self.reaped_status = Some(status);
                Ok(Some(status))
            } else {
                Ok(None)
            }
        }

        fn reap_after_exec_failure_sync(&mut self) -> Result<Option<ExitStatus>, OsError> {
            let RawIoHandle::OsFd(fd) = self.pidfd else {
                return Ok(None);
            };

            let sys_st = waitid_pidfd(fd, false)?;
            let st = sys_st.map(exit_status_from_sys);
            self.reaped_status = st;
            Ok(st)
        }
    }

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

    fn stage_cstr_table_in<'s>(
        scratch: &mut Arena<'s>,
        items: &[&[u8]],
    ) -> Result<&'s [CStrPtr<'s>], SpawnError> {
        let staged_slices = scratch.alloc_with(items.len() + 1, |_| CStrPtr::NULL)?;
        for (idx, &item) in items.iter().enumerate() {
            let c = stage_cstr_in(scratch, item)?;
            if let Some(slot) = staged_slices.get_mut(idx) {
                *slot = CStrPtr::from_cstr(c);
            }
        }

        if let Some(last) = staged_slices.last_mut() {
            *last = CStrPtr::NULL;
        }

        Ok(staged_slices)
    }
}

#[cfg(target_os = "macos")]
mod process_darwin {
    use core::future::Future;

    use carbyne_alloc::Arena;
    use carbyne_io::{IoBuf, RawIoHandle};
    use carbyne_sys::os::darwin::{DarwinSpawnSpec, posix_spawn_child, waitpid_child};
    use carbyne_sys::process::CStrPtr;
    use carbyne_sys::{ErrorKind, Fd, OsError};
    use carbyne_time::Deadline;

    use super::__sim_ipc::process::{
        ChildProcess, ExecutableSpec, ExitStatus, PipeReadCap, PipeWriteCap, ProcessCommand,
        SpawnError, SpawnedChild, StdioSpec, pipe_pair,
    };
    use super::__sim_ipc::signal::Signal;
    use super::darwin_exit_status_from_sys;
    use crate::ShardCtx;

    type ChildStdioTriplet = (Option<Fd>, Option<Fd>, Option<Fd>);

    impl ProcessCommand<'_> {
        /// Spawns the child process via Darwin `posix_spawn` (never `fork`), staging NUL-terminated
        /// `argv`/`envp` pointer arrays in `scratch`.
        #[allow(clippy::too_many_lines)]
        pub fn spawn_in(&self, scratch: &mut Arena<'_>) -> Result<SpawnedChild, SpawnError> {
            // XNU has no `PR_SET_PDEATHSIG` equivalent; fail explicitly rather than silently
            // ignoring `kill_on_parent_death`.
            if self.kill_on_parent_death.is_some() {
                return Err(SpawnError::Os(OsError::unsupported()));
            }

            let mut cwd_fd = match self.current_dir {
                Some(d) => match d.raw_handle() {
                    RawIoHandle::OsFd(fd) => Some(fd),
                    _ => return Err(SpawnError::Os(OsError::bad_handle())),
                },
                None => None,
            };

            let exec_path = match self.executable {
                ExecutableSpec::File(_) => {
                    // XNU lacks `fexecve` / `execveat(AT_EMPTY_PATH)` (§4.12).
                    return Err(SpawnError::Os(OsError::unsupported()));
                }
                ExecutableSpec::AtDir { dir, path } => {
                    let RawIoHandle::OsFd(dfd) = dir.raw_handle() else {
                        return Err(SpawnError::Os(OsError::bad_handle()));
                    };
                    if cwd_fd.is_some() {
                        return Err(SpawnError::Os(OsError::unsupported()));
                    }
                    cwd_fd = Some(dfd);
                    stage_cstr_in(scratch, path)?
                }
                ExecutableSpec::Path(path) => stage_cstr_in(scratch, path)?,
            };

            let default_argv: &[&[u8]] = &[b"proc"];
            let use_argv = if self.argv.is_empty() {
                default_argv
            } else {
                self.argv
            };

            let argv_ptrs = stage_cstr_table_in(scratch, use_argv)?;

            let envp_ptrs: &[CStrPtr<'_>] = if let Some(p_args) = self.inherit_from {
                let env_count = p_args.envs().len().saturating_add(self.envp.len());
                let extra_ptrs = if self.envp.is_empty() {
                    &[][..]
                } else {
                    let ep = stage_cstr_table_in(scratch, self.envp)?;
                    ep.get(..ep.len().saturating_sub(1)).unwrap_or(&[])
                };

                let ptrs = scratch.alloc_with(env_count + 1, |_| CStrPtr::NULL)?;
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
                        *slot = CStrPtr::from_cstr(c);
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
                    *term = CStrPtr::NULL;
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

            let setup_res = (|| -> Result<ChildStdioTriplet, OsError> {
                let need_null = matches!(self.stdin, StdioSpec::Null)
                    || matches!(self.stdout, StdioSpec::Null)
                    || matches!(self.stderr, StdioSpec::Null);
                if need_null {
                    dev_null_fd = Some(carbyne_sys::os::fs::open_dev_null()?);
                }

                let in_fd = match self.stdin {
                    StdioSpec::Inherit => None,
                    StdioSpec::Null => dev_null_fd,
                    StdioSpec::Fd(fd) => Some(fd),
                    StdioSpec::Piped => {
                        let (r, w) = pipe_pair()?;
                        let RawIoHandle::OsFd(r_fd) = r.raw_handle() else {
                            return Err(OsError::bad_handle());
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
                            return Err(OsError::bad_handle());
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
                            return Err(OsError::bad_handle());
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
                        let _ = carbyne_sys::os::fs::close(nfd);
                    }
                    return Err(SpawnError::Os(err));
                }
            };

            let raw_spec = DarwinSpawnSpec {
                path: exec_path,
                argv: argv_ptrs,
                envp: envp_ptrs,
                stdin_fd,
                stdout_fd,
                stderr_fd,
                cwd_fd,
                child_sigmask: self.child_sigmask.as_sys_set(),
            };

            let spawn_res = posix_spawn_child(&raw_spec);

            drop(child_stdin_pipe);
            drop(child_stdout_pipe);
            drop(child_stderr_pipe);
            if let Some(nfd) = dev_null_fd {
                let _ = carbyne_sys::os::fs::close(nfd);
            }

            let pid = spawn_res?;
            Ok(SpawnedChild {
                child: ChildProcess::from_os_pid(pid),
                stdin: parent_stdin,
                stdout: parent_stdout,
                stderr: parent_stderr,
            })
        }

        /// Spawns the child process via `posix_spawn` and returns the completed result asynchronously.
        #[allow(clippy::future_not_send)]
        pub fn spawn_async_in<'b>(
            &self,
            _ctx: ShardCtx<'b>,
            scratch: &mut Arena<'_>,
            buf: IoBuf<'b>,
            _deadline: Option<Deadline>,
        ) -> impl Future<Output = (Result<SpawnedChild, SpawnError>, IoBuf<'b>)> + use<'b> {
            let res = self.spawn_in(scratch);
            async move { (res, buf) }
        }
    }

    impl ChildProcess {
        /// Sends `sig` to this unreaped child process (`ESRCH` / `NotFound` once reaped so a
        /// recycled PID can never be targeted).
        pub fn send_signal(&self, sig: Signal) -> Result<(), OsError> {
            if !self.os_pid_only {
                return Err(OsError::unsupported());
            }
            if self.reaped || self.reaped_status.is_some() {
                return Err(OsError::from_carbyne(ErrorKind::NotFound));
            }

            #[cfg(not(feature = "hosted"))]
            {
                carbyne_sys::os::signal::send_to_process(self.pid, sig)
            }
            #[cfg(feature = "hosted")]
            {
                let _ = sig;
                Err(OsError::unsupported())
            }
        }

        /// Polls non-blockingly (`waitpid(pid, WNOHANG)`) whether the child has exited.
        pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, OsError> {
            if let Some(status) = self.reaped_status {
                return Ok(Some(status));
            }
            if !self.os_pid_only {
                return Err(OsError::unsupported());
            }
            if self.reaped {
                return Err(OsError::from_carbyne(ErrorKind::NotFound));
            }

            self.reaped = true;
            match waitpid_child(self.pid, true) {
                Ok(Some(sys_st)) => {
                    let status = darwin_exit_status_from_sys(sys_st);
                    self.reaped_status = Some(status);
                    Ok(Some(status))
                }
                Ok(None) => {
                    self.reaped = false;
                    Ok(None)
                }
                Err(err) => Err(err),
            }
        }
    }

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

    fn stage_cstr_table_in<'s>(
        scratch: &mut Arena<'s>,
        items: &[&[u8]],
    ) -> Result<&'s [CStrPtr<'s>], SpawnError> {
        let staged_slices = scratch.alloc_with(items.len() + 1, |_| CStrPtr::NULL)?;
        for (idx, &item) in items.iter().enumerate() {
            let c = stage_cstr_in(scratch, item)?;
            if let Some(slot) = staged_slices.get_mut(idx) {
                *slot = CStrPtr::from_cstr(c);
            }
        }

        if let Some(last) = staged_slices.last_mut() {
            *last = CStrPtr::NULL;
        }

        Ok(staged_slices)
    }
}
