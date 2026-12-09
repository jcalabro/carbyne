#![forbid(unsafe_code)]

//! Deterministic virtual `SignalCap`, `ChildProcess` (`PidFd`), and unidirectional pipe model
//! for [`super::cluster::SimEngine`].

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::SlotKey;
use carbyne_io::{CompletionFlags, Interest, OpDescriptor, RawIoHandle};
use carbyne_runtime::__sim_ipc::process::{
    ChildProcess, ExitStatus, PipeReadCap, PipeWriteCap, encode_virtual_exit_status,
};
use carbyne_runtime::__sim_ipc::signal::{SIGNAL_WIRE_BYTES, SignalCap, SignalInfo, SignalSet};
use carbyne_sys::{ErrorKind, OsError};

/// Bit 14 (`0x4000..0x7FFF`) distinguishes virtual IPC descriptors (`SignalCap`, `PidFd`, pipes)
/// from `SimStorage` (`0x0000..0x3FFF`) and `SimNet` (`0x8000..0xFFFF`).
pub const IPC_HANDLE_TAG: u32 = 0x4000;

const IPC_SUBKIND_MASK: u32 = 0x3000;
const IPC_SUBKIND_SIGNAL: u32 = 0x0000;
const IPC_SUBKIND_PROC: u32 = 0x1000;
const IPC_SUBKIND_PIPE_RX: u32 = 0x2000;
const IPC_SUBKIND_PIPE_TX: u32 = 0x3000;
const IPC_INDEX_MASK: u32 = 0x0FFF;

const MAX_SIM_SIGNALS: usize = 16;
const MAX_QUEUED_SIGS: usize = 16;
const MAX_SIM_PROCS: usize = 16;
const MAX_SIM_PIPES: usize = 16;
const PIPE_BUF_CAP: usize = 1024;

#[derive(Debug, Clone, Copy)]
struct SimSignalSlot {
    active: bool,
    node_id: u16,
    shard_id: u16,
    generation: u32,
    mask: SignalSet,
    queue: [SignalInfo; MAX_QUEUED_SIGS],
    q_len: u8,
    waiter: Option<(u16, SlotKey, u32)>,
}

#[derive(Debug, Clone, Copy)]
struct SimProcSlot {
    active: bool,
    node_id: u16,
    generation: u32,
    pid: u32,
    exited: Option<ExitStatus>,
    waiter: Option<(u16, SlotKey)>, // (shard_id, op_key)
}

#[derive(Debug, Clone, Copy)]
struct SimPipeSlot {
    active: bool,
    node_id: u16,
    generation: u32,
    rx_open: bool,
    tx_open: bool,
    buf: [u8; PIPE_BUF_CAP],
    head: u16,
    len: u16,
    rx_waiter: Option<(u16, SlotKey, u32)>,
}

/// `(slot_idx, shard_id, op_key, max_bytes)` of a woken pipe reader.
pub type WokenPipeReader = (usize, u16, SlotKey, u32);

#[derive(Debug, Clone, Copy)]
pub struct IpcCompletion {
    pub node_id: u16,
    pub shard_id: u16,
    pub op_key: SlotKey,
    pub result: Result<u32, OsError>,
    pub flags: CompletionFlags,
}

/// Virtual IPC subsystem embedded inside [`super::cluster::SimEngine`].
#[derive(Debug)]
pub struct SimIpc<'a> {
    signals: &'a mut [SimSignalSlot],
    procs: &'a mut [SimProcSlot],
    pipes: &'a mut [SimPipeSlot],
    next_gen: u32,
    next_pid: u32,
}

impl<'a> SimIpc<'a> {
    pub fn new_in(arena: &mut Arena<'a>) -> Result<Self, AllocError> {
        let dummy_sig = SignalInfo {
            signal: carbyne_runtime::__sim_ipc::signal::Signal::SIGINT,
        };

        let signals = arena.alloc_with(MAX_SIM_SIGNALS, |_| SimSignalSlot {
            active: false,
            node_id: 0,
            shard_id: 0,
            generation: 1,
            mask: SignalSet::empty(),
            queue: [dummy_sig; MAX_QUEUED_SIGS],
            q_len: 0,
            waiter: None,
        })?;

        let procs = arena.alloc_with(MAX_SIM_PROCS, |_| SimProcSlot {
            active: false,
            node_id: 0,
            generation: 1,
            pid: 0,
            exited: None,
            waiter: None,
        })?;

        let pipes = arena.alloc_with(MAX_SIM_PIPES, |_| SimPipeSlot {
            active: false,
            node_id: 0,
            generation: 1,
            rx_open: false,
            tx_open: false,
            buf: [0u8; PIPE_BUF_CAP],
            head: 0,
            len: 0,
            rx_waiter: None,
        })?;

        Ok(Self {
            signals,
            procs,
            pipes,
            next_gen: 1,
            next_pid: 1000,
        })
    }

    #[must_use]
    #[inline]
    pub const fn is_ipc_handle(handle: RawIoHandle) -> bool {
        match handle {
            RawIoHandle::Virtual { id, .. } => (id & 0xC000) == IPC_HANDLE_TAG,
            RawIoHandle::OsFd(_) | RawIoHandle::DirectSlot { .. } => false,
        }
    }

    const fn bump_gen(&mut self) -> u32 {
        let g = self.next_gen;
        self.next_gen = if g == u32::MAX { 1 } else { g + 1 };
        g
    }

    /// Opens a deterministic virtual [`SignalCap`] bound to `(node_id, shard_id)`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn open_signal_cap(
        &mut self,
        node_id: u16,
        shard_id: u16,
        mask: SignalSet,
    ) -> Result<SignalCap, OsError> {
        if mask.is_empty() {
            return Err(OsError::from_sim(ErrorKind::InvalidInput));
        }

        let Some(idx) = self.signals.iter().position(|s| !s.active) else {
            return Err(OsError::from_sim(ErrorKind::TooManyOpenFiles));
        };

        let generation = self.bump_gen();
        if let Some(slot) = self.signals.get_mut(idx) {
            slot.active = true;
            slot.node_id = node_id;
            slot.shard_id = shard_id;
            slot.generation = generation;
            slot.mask = mask;
            slot.q_len = 0;
            slot.waiter = None;
        }

        let id = IPC_HANDLE_TAG | IPC_SUBKIND_SIGNAL | (idx as u32);
        Ok(SignalCap::from_raw(
            RawIoHandle::Virtual { id, generation },
            mask,
        ))
    }

    /// Enqueues `info` onto every matching virtual [`SignalCap`] on `(node_id, shard_id)`
    /// (coalescing duplicate standard POSIX signals `1..31` like Linux `signalfd`) and returns
    /// any parked `(slot_idx, waiter_shard, op_key, max_bytes)` read waiter to fulfill immediately.
    pub fn inject_signal(
        &mut self,
        node_id: u16,
        shard_id: u16,
        info: SignalInfo,
    ) -> Option<(usize, u16, SlotKey, u32)> {
        let mut wake_out = None;
        for (idx, slot) in self.signals.iter_mut().enumerate() {
            if !slot.active
                || slot.node_id != node_id
                || slot.shard_id != shard_id
                || !slot.mask.contains(info.signal)
            {
                continue;
            }

            let cur_len = slot.q_len as usize;
            let coalesced = slot
                .queue
                .get(..cur_len)
                .is_some_and(|q| q.iter().any(|existing| existing.signal == info.signal));
            if !coalesced
                && cur_len < MAX_QUEUED_SIGS
                && let Some(dst) = slot.queue.get_mut(cur_len)
            {
                *dst = info;
                slot.q_len += 1;
            }

            if wake_out.is_none()
                && let Some((w_shard, op_key, max_b)) = slot.waiter.take()
            {
                wake_out = Some((idx, w_shard, op_key, max_b));
            }
        }

        wake_out
    }

    /// Drains queued `128 B` `signalfd_siginfo` records from signal slot `idx` into `dst_buf`,
    /// dequeuing lowest signal numbers first (matching Linux `dequeue_signal`).
    #[allow(clippy::cast_possible_truncation)]
    pub fn drain_signal_records(&mut self, idx: usize, dst_buf: &mut [u8]) -> Result<u32, OsError> {
        let Some(slot) = self.signals.get_mut(idx) else {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        };

        if !slot.active {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        }

        let max_recs = dst_buf.len() / SIGNAL_WIRE_BYTES;
        if max_recs == 0 {
            return Err(OsError::from_sim(ErrorKind::InvalidInput));
        }

        let to_pop = (slot.q_len as usize).min(max_recs);
        for i in 0..to_pop {
            let cur_len = slot.q_len as usize;
            let mut best_pos = 0usize;
            for j in 1..cur_len {
                if let (Some(cand), Some(best)) = (slot.queue.get(j), slot.queue.get(best_pos))
                    && cand.signal.index() < best.signal.index()
                {
                    best_pos = j;
                }
            }

            if let Some(&info) = slot.queue.get(best_pos) {
                let encoded = info.encode_wire();
                let off = i * SIGNAL_WIRE_BYTES;
                if let Some(out_slice) = dst_buf.get_mut(off..off + SIGNAL_WIRE_BYTES) {
                    out_slice.copy_from_slice(&encoded);
                }
            }

            if best_pos + 1 < cur_len {
                slot.queue.copy_within((best_pos + 1)..cur_len, best_pos);
            }

            slot.q_len = slot.q_len.saturating_sub(1);
        }

        Ok((to_pop * SIGNAL_WIRE_BYTES) as u32)
    }

    /// Creates a deterministic virtual [`ChildProcess`] (`PidFd`) on `node_id`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn spawn_virtual_process(&mut self, node_id: u16) -> Result<ChildProcess, OsError> {
        let Some(idx) = self.procs.iter().position(|p| !p.active) else {
            return Err(OsError::from_sim(ErrorKind::TooManyOpenFiles));
        };

        let generation = self.bump_gen();
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1000);

        if let Some(slot) = self.procs.get_mut(idx) {
            slot.active = true;
            slot.node_id = node_id;
            slot.generation = generation;
            slot.pid = pid;
            slot.exited = None;
            slot.waiter = None;
        }

        let id = IPC_HANDLE_TAG | IPC_SUBKIND_PROC | (idx as u32);
        Ok(ChildProcess::from_raw(
            pid,
            RawIoHandle::Virtual { id, generation },
        ))
    }

    /// Transitions a virtual [`ChildProcess`] (`raw_pidfd`) to `status`, returning any parked
    /// `PollAdd` completion to schedule immediately.
    pub fn complete_virtual_process(
        &mut self,
        raw_pidfd: RawIoHandle,
        status: ExitStatus,
    ) -> Option<IpcCompletion> {
        let RawIoHandle::Virtual { id, generation } = raw_pidfd else {
            return None;
        };

        if (id & 0xF000) != (IPC_HANDLE_TAG | IPC_SUBKIND_PROC) {
            return None;
        }

        let idx = (id & IPC_INDEX_MASK) as usize;
        let slot = self.procs.get_mut(idx)?;
        if !slot.active || slot.generation != generation {
            return None;
        }

        slot.exited = Some(status);
        let (shard_id, op_key) = slot.waiter.take()?;
        Some(IpcCompletion {
            node_id: slot.node_id,
            shard_id,
            op_key,
            result: Ok(encode_virtual_exit_status(status)),
            flags: CompletionFlags::NONE,
        })
    }

    /// Creates a connected virtual `(PipeReadCap, PipeWriteCap)` pair on `node_id`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn open_pipe_pair(&mut self, node_id: u16) -> Result<(PipeReadCap, PipeWriteCap), OsError> {
        let Some(idx) = self.pipes.iter().position(|p| !p.active) else {
            return Err(OsError::from_sim(ErrorKind::TooManyOpenFiles));
        };

        let generation = self.bump_gen();
        if let Some(slot) = self.pipes.get_mut(idx) {
            slot.active = true;
            slot.node_id = node_id;
            slot.generation = generation;
            slot.rx_open = true;
            slot.tx_open = true;
            slot.head = 0;
            slot.len = 0;
            slot.rx_waiter = None;
        }

        let rx_id = IPC_HANDLE_TAG | IPC_SUBKIND_PIPE_RX | (idx as u32);
        let tx_id = IPC_HANDLE_TAG | IPC_SUBKIND_PIPE_TX | (idx as u32);
        Ok((
            PipeReadCap::from_raw(RawIoHandle::Virtual {
                id: rx_id,
                generation,
            }),
            PipeWriteCap::from_raw(RawIoHandle::Virtual {
                id: tx_id,
                generation,
            }),
        ))
    }

    /// Drains up to `dst_buf.len()` bytes from virtual pipe `idx`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn drain_pipe_bytes(&mut self, idx: usize, dst_buf: &mut [u8]) -> Result<u32, OsError> {
        let Some(slot) = self.pipes.get_mut(idx) else {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        };

        if !slot.active || !slot.rx_open {
            return Err(OsError::from_sim(ErrorKind::BadHandle));
        }

        let to_read = (slot.len as usize).min(dst_buf.len());
        for (i, out_b) in dst_buf.iter_mut().take(to_read).enumerate() {
            let pos = ((slot.head as usize) + i) % PIPE_BUF_CAP;
            *out_b = slot.buf.get(pos).copied().unwrap_or(0);
        }

        slot.head = ((slot.head as usize + to_read) % PIPE_BUF_CAP) as u16;
        slot.len = slot.len.saturating_sub(to_read as u16);
        Ok(to_read as u32)
    }

    /// Handles an IPC `OpDescriptor` (`ReadAt`, `WriteAt`, `PollAdd`, `Close`).
    /// Returns `(immediate_result_if_completed, optional_woken_peer_pipe_reader)`.
    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub fn submit_op(
        &mut self,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        op: &OpDescriptor,
        write_src: &[u8],
        read_dst: &mut [u8],
    ) -> (Option<Result<u32, OsError>>, Option<WokenPipeReader>) {
        match *op {
            OpDescriptor::ReadAt { handle, len, .. } => {
                let RawIoHandle::Virtual { id, generation } = handle else {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                };

                let idx = (id & IPC_INDEX_MASK) as usize;
                match id & IPC_SUBKIND_MASK {
                    IPC_SUBKIND_SIGNAL => {
                        let Some(slot) = self.signals.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active
                            || slot.generation != generation
                            || slot.node_id != node_id
                            || read_dst.len() < SIGNAL_WIRE_BYTES
                        {
                            return (
                                Some(Err(if read_dst.len() < SIGNAL_WIRE_BYTES {
                                    OsError::from_sim(ErrorKind::InvalidInput)
                                } else {
                                    OsError::from_sim(ErrorKind::BadHandle)
                                })),
                                None,
                            );
                        }

                        if slot.q_len > 0 {
                            let res = self.drain_signal_records(idx, read_dst);
                            (Some(res), None)
                        } else {
                            slot.waiter = Some((shard_id, op_key, len));
                            (None, None)
                        }
                    }
                    IPC_SUBKIND_PIPE_RX => {
                        let Some(slot) = self.pipes.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active
                            || !slot.rx_open
                            || slot.generation != generation
                            || slot.node_id != node_id
                        {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        if slot.len > 0 {
                            let res = self.drain_pipe_bytes(idx, read_dst);
                            (Some(res), None)
                        } else if !slot.tx_open {
                            (Some(Ok(0)), None) // Clean EOF!
                        } else {
                            slot.rx_waiter = Some((shard_id, op_key, len));
                            (None, None)
                        }
                    }
                    _ => (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None),
                }
            }
            OpDescriptor::WriteAt { handle, len, .. } => {
                let RawIoHandle::Virtual { id, generation } = handle else {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                };

                if (id & IPC_SUBKIND_MASK) != IPC_SUBKIND_PIPE_TX {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                }

                let idx = (id & IPC_INDEX_MASK) as usize;
                let Some(slot) = self.pipes.get_mut(idx) else {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                };

                if !slot.active
                    || !slot.tx_open
                    || slot.generation != generation
                    || slot.node_id != node_id
                {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                }

                if !slot.rx_open {
                    return (Some(Err(OsError::from_sim(ErrorKind::BrokenPipe))), None);
                }

                let req = (len as usize).min(write_src.len());
                if req == 0 {
                    return (Some(Ok(0)), None);
                }

                let space = PIPE_BUF_CAP.saturating_sub(slot.len as usize);
                if space == 0 {
                    return (Some(Err(OsError::from_sim(ErrorKind::WouldBlock))), None);
                }

                let n_write = req.min(space);
                for (i, &b) in write_src.iter().take(n_write).enumerate() {
                    let pos = ((slot.head as usize) + (slot.len as usize) + i) % PIPE_BUF_CAP;
                    if let Some(dst) = slot.buf.get_mut(pos) {
                        *dst = b;
                    }
                }

                slot.len = slot.len.saturating_add(n_write as u16);
                let wake_rx = slot
                    .rx_waiter
                    .take()
                    .map(|(rx_shard, rx_key, max_b)| (idx, rx_shard, rx_key, max_b));
                (Some(Ok(n_write as u32)), wake_rx)
            }
            OpDescriptor::PollAdd { handle, interest } => {
                let RawIoHandle::Virtual { id, generation } = handle else {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                };

                let idx = (id & IPC_INDEX_MASK) as usize;
                match id & IPC_SUBKIND_MASK {
                    IPC_SUBKIND_PROC => {
                        let Some(slot) = self.procs.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active || slot.generation != generation || slot.node_id != node_id
                        {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        if !interest.contains(Interest::READABLE) {
                            return (Some(Err(OsError::from_sim(ErrorKind::InvalidInput))), None);
                        }

                        if let Some(st) = slot.exited {
                            (Some(Ok(encode_virtual_exit_status(st))), None)
                        } else {
                            slot.waiter = Some((shard_id, op_key));
                            (None, None)
                        }
                    }
                    IPC_SUBKIND_SIGNAL => {
                        let Some(slot) = self.signals.get(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active || slot.generation != generation || slot.node_id != node_id
                        {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        if slot.q_len > 0 {
                            (Some(Ok(u32::from(Interest::READABLE.bits()))), None)
                        } else {
                            (Some(Err(OsError::from_sim(ErrorKind::Unsupported))), None)
                        }
                    }
                    _ => (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None),
                }
            }
            OpDescriptor::Close { handle } => {
                let RawIoHandle::Virtual { id, generation } = handle else {
                    return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                };

                let idx = (id & IPC_INDEX_MASK) as usize;
                match id & IPC_SUBKIND_MASK {
                    IPC_SUBKIND_SIGNAL => {
                        let Some(slot) = self.signals.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active || slot.generation != generation {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        slot.active = false;
                        slot.waiter = None;
                        (Some(Ok(0)), None)
                    }
                    IPC_SUBKIND_PROC => {
                        let Some(slot) = self.procs.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active || slot.generation != generation {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        slot.active = false;
                        slot.waiter = None;
                        (Some(Ok(0)), None)
                    }
                    IPC_SUBKIND_PIPE_RX => {
                        let Some(slot) = self.pipes.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active || !slot.rx_open || slot.generation != generation {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        slot.rx_open = false;
                        slot.rx_waiter = None;
                        if !slot.tx_open {
                            slot.active = false;
                        }

                        (Some(Ok(0)), None)
                    }
                    IPC_SUBKIND_PIPE_TX => {
                        let Some(slot) = self.pipes.get_mut(idx) else {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        };

                        if !slot.active || !slot.tx_open || slot.generation != generation {
                            return (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None);
                        }

                        slot.tx_open = false;
                        let wake_eof = slot
                            .rx_waiter
                            .take()
                            .map(|(rx_shard, rx_key, max_b)| (idx, rx_shard, rx_key, max_b));
                        if !slot.rx_open {
                            slot.active = false;
                        }

                        (Some(Ok(0)), wake_eof)
                    }
                    _ => (Some(Err(OsError::from_sim(ErrorKind::BadHandle))), None),
                }
            }
            _ => (Some(Err(OsError::from_sim(ErrorKind::Unsupported))), None),
        }
    }

    /// Cancels a parked `SignalCap`, `ChildProcess`, or `PipeReadCap` waiter matching `target_key`.
    pub fn cancel_waiter(&mut self, node_id: u16, shard_id: u16, target_key: SlotKey) -> bool {
        for s in self.signals.iter_mut() {
            if s.active
                && s.node_id == node_id
                && s.waiter
                    .is_some_and(|(sh, k, _)| sh == shard_id && k == target_key)
            {
                s.waiter = None;
                return true;
            }
        }

        for p in self.procs.iter_mut() {
            if p.active && p.node_id == node_id && p.waiter == Some((shard_id, target_key)) {
                p.waiter = None;
                return true;
            }
        }

        for pipe in self.pipes.iter_mut() {
            if pipe.active
                && pipe.node_id == node_id
                && pipe
                    .rx_waiter
                    .is_some_and(|(sh, k, _)| sh == shard_id && k == target_key)
            {
                pipe.rx_waiter = None;
                return true;
            }
        }

        false
    }

    /// Purges all virtual IPC descriptors belonging to `node_id` upon simulated power-loss crash.
    pub fn on_node_crash(&mut self, node_id: u16) {
        for s in self.signals.iter_mut() {
            if s.node_id == node_id {
                s.active = false;
                s.waiter = None;
            }
        }

        for p in self.procs.iter_mut() {
            if p.node_id == node_id {
                p.active = false;
                p.waiter = None;
            }
        }

        for pipe in self.pipes.iter_mut() {
            if pipe.node_id == node_id {
                pipe.active = false;
                pipe.rx_waiter = None;
            }
        }
    }
}
