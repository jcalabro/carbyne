use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::future::Future;
use core::mem::{self, MaybeUninit};
use core::ptr::{self, NonNull};

use crate::Errno;
use crate::alloc::{Align, AllocError, Arena};
use crate::bytes::ByteBuf;
use crate::collections::{FullError, SlotKey};
use crate::io::{
    Completion, CompletionFlags, DirCap, IoPool, IoPoolConfig, OpDescriptor, ShardId, TcpConn,
    TcpListenerCap, UdpSock,
};
use crate::net::SocketAddr;
use crate::rand::{Rng, Seed};
use crate::rt::{InlineSlabConfig, ShardConfig, ShardCtx, ShardExecutor, TaskExecState, WaitKind};
use crate::time::{Duration, Instant};
use crate::trace::{Field, Level, OverflowPolicy, SpanId, Tracer};

use super::clock::{SimClockConfig, SimNodeClock};
use super::fault::{
    FaultController, FaultFilter, FaultKind, RecordedFault, SwarmProfile, Watermarks,
    fnv_mix_bytes, fnv_mix_u64,
};
use super::net::{NetStepOutput, NetWireEvent, SimNet, SimNetConfig};
use super::smp::SimSmp;
use super::storage::{SimStorage, SimStorageConfig};
use super::wheel::{EventToken, EventWheel};

/// Configuration for a multi-node × multi-shard [`SimEngine`] cluster.
#[derive(Debug, Clone, Copy)]
pub struct SimConfig {
    pub seed: Seed,
    pub num_nodes: u16,
    pub shards_per_node: u16,
    pub event_wheel_cap: u32,
    pub max_tasks_per_shard: u32,
    pub max_timers_per_shard: u32,
    pub max_io_per_shard: u32,
    pub io_buf_size: u32,
    pub io_bufs_per_shard: u16,
    pub node_partition_bytes: usize,
    pub trace_ring_bytes: usize,
    pub max_recorded_faults: usize,
    pub max_buggify_sites: usize,
    pub poll_budget_per_tick: usize,
    pub profile: SwarmProfile,
    pub storage: SimStorageConfig,
    pub net: SimNetConfig,
}

impl SimConfig {
    /// Creates a multi-node × multi-shard simulation configuration from `seed`.
    #[must_use]
    pub const fn new(seed: Seed, num_nodes: u16, shards_per_node: u16) -> Self {
        let nodes = if num_nodes == 0 { 1 } else { num_nodes };
        let shards = if shards_per_node == 0 {
            1
        } else {
            shards_per_node
        };
        Self {
            seed,
            num_nodes: nodes,
            shards_per_node: shards,
            event_wheel_cap: 2_048,
            max_tasks_per_shard: 64,
            max_timers_per_shard: 64,
            max_io_per_shard: 64,
            io_buf_size: 4_096,
            io_bufs_per_shard: 16,
            node_partition_bytes: (shards as usize) * (384 * 1024),
            trace_ring_bytes: 16 * 1024,
            max_recorded_faults: 512,
            max_buggify_sites: 64,
            poll_budget_per_tick: 64,
            profile: SwarmProfile::healthy(),
            storage: SimStorageConfig {
                num_nodes: nodes,
                max_inodes_per_node: 24,
                max_open_handles: 64,
                sector_pool_cap: 512,
                max_sectors_per_node: 256,
            },
            net: SimNetConfig {
                num_nodes: nodes,
                max_sockets: 64,
                packet_pool_cap: 128,
                ephemeral_port_limit: 4_096,
            },
        }
    }
}

/// Internal event scheduled onto [`SimEngine`]'s 6-Level Bitmask [`EventWheel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimEvent {
    ShardPoll {
        node_id: u16,
        shard_id: u16,
    },
    TimerWake {
        node_id: u16,
        shard_id: u16,
    },
    CqeDeliver {
        node_id: u16,
        shard_id: u16,
        op_key_raw: u64,
        raw_res: i32,
        raw_flags: u32,
    },
    NetWire(NetWireEvent),
    SmpDeliver {
        node_id: u16,
        src_shard: u16,
        dst_shard: u16,
    },
}

impl SimEvent {
    const SENTINEL: Self = Self::ShardPoll {
        node_id: 0,
        shard_id: 0,
    };

    #[inline]
    const fn targets_node(&self, target_node: u16) -> bool {
        match *self {
            Self::ShardPoll { node_id, .. }
            | Self::TimerWake { node_id, .. }
            | Self::CqeDeliver { node_id, .. }
            | Self::SmpDeliver { node_id, .. } => node_id == target_node,
            Self::NetWire(_) => false,
        }
    }
}

/// Single hop in a wait-for cycle reconstructed by [`DeadlockReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitCycleEdge {
    pub node_id: u16,
    pub shard_id: u16,
    pub task_key_raw: u64,
    pub wait_kind: WaitKind,
    pub resource_id: u64,
}

/// Diagnostic report produced automatically when a simulated cluster stalls with waiting tasks.
#[derive(Clone, Copy)]
pub struct DeadlockReport {
    pub seed: Seed,
    pub at_ns: u64,
    pub stalled_tasks: u32,
    pub edges: [WaitCycleEdge; 16],
    pub edge_len: usize,
}

impl fmt::Debug for DeadlockReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeadlockReport")
            .field("seed", &self.seed)
            .field("at_ns", &self.at_ns)
            .field("stalled_tasks", &self.stalled_tasks)
            .field("cycle_len", &self.edge_len)
            .finish_non_exhaustive()
    }
}

impl DeadlockReport {
    /// Formats a deterministic human-readable `TaskId -> Resource -> TaskId` cycle report + seed
    /// into `out` with zero heap allocations.
    pub fn format_into(&self, out: &mut ByteBuf<'_>) {
        out.clear();
        let seed_head = u64::from_le_bytes(self.seed.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
        let _ = fmt::write(
            out,
            format_args!(
                "DEADLOCK DETECTED at t={}ns (seed_lo=0x{:016x}, {:?}, stalled_tasks={}):\n  ",
                self.at_ns, seed_head, self.seed, self.stalled_tasks
            ),
        );
        for (i, e) in self.edges.iter().take(self.edge_len).enumerate() {
            if i > 0 {
                let _ = out.put_slice(b" -> ");
            }
            let _ = fmt::write(
                out,
                format_args!(
                    "n{}s{}t(0x{:x}) --[{:?}(0x{:x})]",
                    e.node_id, e.shard_id, e.task_key_raw, e.wait_kind, e.resource_id
                ),
            );
        }
        if let Some(first) = self.edges.first().filter(|_| self.edge_len > 0) {
            let _ = fmt::write(
                out,
                format_args!(
                    " -> n{}s{}t(0x{:x})\n",
                    first.node_id, first.shard_id, first.task_key_raw
                ),
            );
        } else {
            let _ = out.put_slice(b"\n");
        }
    }
}

/// Outcome of advancing [`SimEngine`] up to a time or step bound.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::large_enum_variant)]
pub enum RunOutcome {
    /// All spawned tasks across all online nodes completed cleanly.
    Quiescent { events_processed: u64, now_ns: u64 },
    /// Simulation reached the caller's virtual time or event-count limit.
    ReachedLimit { events_processed: u64, now_ns: u64 },
    /// Cluster reached event quiescence while tasks remained blocked in a wait cycle!
    Deadlocked(DeadlockReport),
}

struct FaultBridge<'a> {
    borrowed: Cell<bool>,
    cur_ns: Cell<u64>,
    cur_node: Cell<u16>,
    ctrl: UnsafeCell<FaultController<'a>>,
}

impl<'a> FaultBridge<'a> {
    #[inline]
    #[allow(unsafe_code)]
    fn with<R, F: FnOnce(&mut FaultController<'a>) -> R>(&self, f: F) -> R {
        if self.borrowed.replace(true) {
            crate::exit(137);
        }
        // SAFETY: Single-threaded simulation bridge guarded by `self.borrowed`.
        let out = f(unsafe { &mut *self.ctrl.get() });
        self.borrowed.set(false);
        out
    }
}

#[allow(unsafe_code)]
fn sim_buggify_hook(raw_ctx: *const (), site: &'static str, _rng: &mut Rng) -> bool {
    if raw_ctx.is_null() {
        return false;
    }
    let mut site_hash = 0xcbf2_9ce4_8422_2325_u64;
    for &b in site.as_bytes() {
        site_hash ^= u64::from(b);
        site_hash = site_hash.wrapping_mul(0x0100_0000_01b3);
    }
    // SAFETY: `raw_ctx` points to the arena-pinned `&'a FaultBridge<'a>` living as long as `SimEngine`.
    let bridge = unsafe { &*raw_ctx.cast::<FaultBridge<'_>>() };
    bridge.with(|fc| fc.eval_buggify(site_hash, bridge.cur_ns.get(), bridge.cur_node.get()))
}

struct ShardSimSlot<'a> {
    exec: Option<ShardExecutor<'a>>,
    io_pool: Option<&'a IoPool<'a>>,
    poll_scheduled: bool,
    timer_token: Option<EventToken>,
    timer_global_ns: u64,
}

struct NodePartition<'a> {
    ptr: NonNull<MaybeUninit<u8>>,
    cap: usize,
    virgin_zeroed: bool,
    online: bool,
    boot_epoch: u32,
    clock: SimNodeClock,
    _marker: core::marker::PhantomData<&'a mut [MaybeUninit<u8>]>,
}

#[derive(Clone, Copy)]
struct StagedCapture {
    key: Option<SlotKey>,
    op: OpDescriptor,
}

/// Multi-node × multi-shard deterministic simulation engine (`rcore::sim::SimEngine`).
///
/// Multiplexes `M` virtual nodes × `K` virtual shards on 1 OS thread over an Inductive 6-Level
/// Bitmask [`EventWheel`], pairing hostile [`SimNet`] + [`SimStorage`] + [`SimNodeClock`] +
/// [`FaultController`] with hard power-cord-pull node crashes (`0` `Drop` execution!).
pub struct SimEngine<'a> {
    cfg: SimConfig,
    wheel: EventWheel<'a, SimEvent>,
    nodes: &'a mut [NodePartition<'a>],
    shards: &'a mut [ShardSimSlot<'a>],
    storage: SimStorage<'a>,
    net: SimNet<'a>,
    fault_bridge: &'a FaultBridge<'a>,
    tracer: Tracer<'a, SimNodeClock>,
}

impl fmt::Debug for SimEngine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimEngine")
            .field("seed", &self.cfg.seed)
            .field("num_nodes", &self.cfg.num_nodes)
            .field("shards_per_node", &self.cfg.shards_per_node)
            .field("now_ns", &self.wheel.now_ns())
            .field("queued_events", &self.wheel.len())
            .finish()
    }
}

impl<'a> SimEngine<'a> {
    /// Carves and boots an `M x K` [`SimEngine`] cluster inside `arena` with zero heap allocations.
    #[allow(unsafe_code, clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub fn new_in(arena: &mut Arena<'a>, mut cfg: SimConfig) -> Result<Self, AllocError> {
        cfg.num_nodes = cfg.num_nodes.max(1);
        cfg.shards_per_node = cfg.shards_per_node.max(1);
        cfg.storage.num_nodes = cfg.num_nodes;
        cfg.net.num_nodes = cfg.num_nodes;

        let n_nodes = cfg.num_nodes as usize;
        let n_shards = cfg.shards_per_node as usize;
        let total_shards = n_nodes
            .checked_mul(n_shards)
            .ok_or(AllocError::LayoutOverflow)?;
        let part_bytes = cfg.node_partition_bytes.max(64 * 1024);

        let wheel = EventWheel::new_in(arena, cfg.event_wheel_cap.max(64), 0, SimEvent::SENTINEL)?;
        let storage = SimStorage::new_in(arena, cfg.storage)?;
        let net = SimNet::new_in(arena, cfg.net)?;
        let fc = FaultController::new_in(
            arena,
            cfg.seed,
            cfg.profile,
            cfg.max_recorded_faults,
            cfg.max_buggify_sites,
        )?;
        let fault_bridge: &'a FaultBridge<'a> = arena.alloc_val(FaultBridge {
            borrowed: Cell::new(false),
            cur_ns: Cell::new(0),
            cur_node: Cell::new(0),
            ctrl: UnsafeCell::new(fc),
        })?;
        let tracer = Tracer::new_in(
            arena,
            cfg.trace_ring_bytes.max(512),
            SimNodeClock::new(0, SimClockConfig::default()),
            Level::Trace,
            OverflowPolicy::DropNewest,
        )?;

        let mut clock_rng = Rng::from_seed(cfg.seed.derive(b"sim.clocks", 0));
        let max_skew = cfg.profile.clock_max_skew_ppm.unsigned_abs();

        let nodes = arena.alloc_with(n_nodes, |_| NodePartition {
            ptr: NonNull::dangling(),
            cap: 0,
            virgin_zeroed: false,
            online: false,
            boot_epoch: 0,
            clock: SimNodeClock::new(0, SimClockConfig::default()),
            _marker: core::marker::PhantomData,
        })?;
        for (i, np) in nodes.iter_mut().enumerate() {
            let was_virgin = arena.is_virgin_zeroed();
            let raw_slice =
                arena.alloc_uninit_aligned::<MaybeUninit<u8>>(part_bytes, Align::PAGE_4K)?;
            // SAFETY: `raw_slice` is non-empty (`part_bytes >= 64 KiB`) and non-null.
            let ptr = unsafe { NonNull::new_unchecked(raw_slice.as_mut_ptr().cast()) };
            let skew = if max_skew > 0 {
                let span = u64::from(max_skew) * 2 + 1;
                #[allow(clippy::cast_possible_wrap)]
                let drawn = (clock_rng.range_u64(span).unwrap_or(0) as i64) - i64::from(max_skew);
                drawn as i32
            } else {
                0
            };
            let boot_off = clock_rng.range_u64(5_000_000).unwrap_or(0);
            *np = NodePartition {
                ptr,
                cap: part_bytes,
                virgin_zeroed: was_virgin,
                online: false,
                boot_epoch: 0,
                clock: SimNodeClock::new(
                    0,
                    SimClockConfig {
                        boot_offset_ns: boot_off.wrapping_mul(i as u64),
                        skew_ppm: if i == 0 && cfg.num_nodes == 1 {
                            0
                        } else {
                            skew
                        },
                    },
                ),
                _marker: core::marker::PhantomData,
            };
        }

        let shards = arena.alloc_with(total_shards, |_| ShardSimSlot {
            exec: None,
            io_pool: None,
            poll_scheduled: false,
            timer_token: None,
            timer_global_ns: u64::MAX,
        })?;

        let mut engine = Self {
            cfg,
            wheel,
            nodes,
            shards,
            storage,
            net,
            fault_bridge,
            tracer,
        };

        for node_id in 0..cfg.num_nodes {
            engine.boot_node_shards(node_id)?;
        }

        Ok(engine)
    }

    #[must_use]
    #[inline]
    pub const fn seed(&self) -> Seed {
        self.cfg.seed
    }

    #[must_use]
    #[inline]
    pub const fn num_nodes(&self) -> u16 {
        self.cfg.num_nodes
    }

    #[must_use]
    #[inline]
    pub const fn shards_per_node(&self) -> u16 {
        self.cfg.shards_per_node
    }

    #[must_use]
    #[inline]
    pub const fn now_ns(&self) -> u64 {
        self.wheel.now_ns()
    }

    #[must_use]
    #[inline]
    pub const fn total_events_popped(&self) -> u64 {
        self.wheel.total_popped()
    }

    #[must_use]
    #[inline]
    pub fn is_node_online(&self, node_id: u16) -> bool {
        self.nodes.get(node_id as usize).is_some_and(|n| n.online)
    }

    #[inline]
    pub const fn storage_mut(&mut self) -> &mut SimStorage<'a> {
        &mut self.storage
    }

    #[must_use]
    #[inline]
    pub const fn storage(&self) -> &SimStorage<'a> {
        &self.storage
    }

    #[inline]
    pub const fn net_mut(&mut self) -> &mut SimNet<'a> {
        &mut self.net
    }

    #[must_use]
    #[inline]
    pub const fn net(&self) -> &SimNet<'a> {
        &self.net
    }

    #[inline]
    pub fn with_faults<R, F: FnOnce(&mut FaultController<'a>) -> R>(&self, f: F) -> R {
        self.fault_bridge.with(f)
    }

    pub fn set_fault_filter(&self, filter: Option<FaultFilter<'_>>) {
        self.fault_bridge.with(|fc| fc.set_filter(filter));
    }

    pub fn set_swarm_profile(&mut self, profile: SwarmProfile) {
        self.cfg.profile = profile;
        self.fault_bridge.with(|fc| fc.set_profile(profile));
    }

    pub fn note_committed_ops(&self, count: u64) {
        self.fault_bridge.with(|fc| fc.note_committed_ops(count));
    }

    #[must_use]
    pub fn watermarks(&self) -> Watermarks {
        self.fault_bridge
            .with(|fc| fc.watermarks(self.wheel.total_popped()))
    }

    pub fn copy_recorded_faults(&self, dst: &mut [RecordedFault]) -> usize {
        self.fault_bridge.with(|fc| {
            let src = fc.recorded_faults();
            let n = src.len().min(dst.len());
            if let (Some(d), Some(s)) = (dst.get_mut(..n), src.get(..n)) {
                d.copy_from_slice(s);
            }
            n
        })
    }

    /// Adjusts `node_id`'s oscillator rate skew in parts-per-million (`-250_000..=+250_000`).
    pub fn set_node_clock_skew_ppm(&mut self, node_id: u16, skew_ppm: i32) {
        let now = self.wheel.now_ns();
        if let Some(np) = self.nodes.get_mut(node_id as usize) {
            np.clock.set_skew_ppm(now, skew_ppm);
        }
    }

    /// Opens `node_id`'s confined virtual root directory [`DirCap`].
    pub fn open_node_root_dir(&mut self, node_id: u16) -> Result<DirCap, Errno> {
        if !self.is_node_online(node_id) {
            return Err(Errno::ENODEV);
        }
        self.storage.open_root_dir(node_id)
    }

    pub fn bind_tcp_listener(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(TcpListenerCap, SocketAddr), Errno> {
        if !self.is_node_online(node_id) {
            return Err(Errno::ENODEV);
        }
        self.net.bind_tcp_listener(node_id, port)
    }

    pub fn open_tcp_socket(&mut self, node_id: u16) -> Result<TcpConn, Errno> {
        if !self.is_node_online(node_id) {
            return Err(Errno::ENODEV);
        }
        self.net.open_tcp_socket(node_id)
    }

    pub fn bind_udp_socket(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(UdpSock, SocketAddr), Errno> {
        if !self.is_node_online(node_id) {
            return Err(Errno::ENODEV);
        }
        self.net.bind_udp_socket(node_id, port)
    }

    /// Returns `(ShardCtx<'a>, &'a IoPool<'a>)` for an online `(node_id, shard_id)`.
    #[must_use]
    pub fn shard_handles(
        &self,
        node_id: u16,
        shard_id: ShardId,
    ) -> Option<(ShardCtx<'a>, &'a IoPool<'a>)> {
        if !self.is_node_online(node_id) {
            return None;
        }
        let s_idx = self.shard_index(node_id, shard_id.as_u16())?;
        let slot = self.shards.get(s_idx)?;
        let exec = slot.exec.as_ref()?;
        let pool = slot.io_pool?;
        Some((exec.ctx(), pool))
    }

    /// Spawns a task onto `(node_id, shard_id)` and schedules its initial reactor poll on `EventWheel`.
    pub fn spawn_on<F>(
        &mut self,
        node_id: u16,
        shard_id: ShardId,
        fut: F,
    ) -> Result<(), FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        let Some((ctx, _)) = self.shard_handles(node_id, shard_id) else {
            return Err(FullError(fut));
        };
        let handle = ctx.spawn(fut)?;
        handle.detach();
        self.schedule_shard_poll(node_id, shard_id.as_u16(), self.wheel.now_ns());
        Ok(())
    }

    /// Drains any newly staged SPSC transit messages from `smp` onto `EventWheel` with `40 ns..250 µs` jitter.
    pub fn pump_smp<T: 'a>(&mut self, smp: &SimSmp<'a, T>) {
        let now = self.wheel.now_ns();
        while let Some(d) = smp.pop_staged_delivery() {
            let lat = self.fault_bridge.with(|fc| {
                let p = *fc.profile();
                let spike = fc.decide_ppm(
                    FaultKind::SmpLatencySpike,
                    p.smp_spike_ppm,
                    now,
                    d.node_id,
                    u64::from(d.dst_shard),
                );
                if spike {
                    p.smp_spike_ns
                } else {
                    let span = p
                        .smp_max_latency_ns
                        .saturating_sub(p.smp_min_latency_ns)
                        .max(1);
                    p.smp_min_latency_ns
                        .saturating_add(fc.rng_mut().range_u64(span).unwrap_or(0))
                }
            });
            let deliver_ns = smp.reserve_delivery_time(
                d.node_id,
                ShardId::new(d.src_shard),
                ShardId::new(d.dst_shard),
                now.saturating_add(lat),
            );
            let _ = self.wheel.push(
                deliver_ns,
                SimEvent::SmpDeliver {
                    node_id: d.node_id,
                    src_shard: d.src_shard,
                    dst_shard: d.dst_shard,
                },
            );
        }
    }

    /// Simulates an instant power-cord-pull crash of `node_id`:
    /// - Calls `prepare_hard_crash_forget()` + `core::mem::forget` on all shard executors and DMA pools
    ///   (**zero Rust `Drop` destructors run!**).
    /// - Marks `node_id`'s memory partition uninitialized under Miri.
    /// - Drops un-`fsync`ed directory dentries (`M1`) and applies `512 B` torn sectors (`M2`) / volatile loss (`M7`).
    /// - Resets all open sockets on `node_id` and schedules `RST` packets to remote peers.
    #[allow(unsafe_code)]
    pub fn crash_node(&mut self, node_id: u16) {
        let Some(is_on) = self.nodes.get(node_id as usize).map(|n| n.online) else {
            return;
        };
        if !is_on {
            return;
        }
        let now = self.wheel.now_ns();
        let _ = self.fault_bridge.with(|fc| {
            fc.decide_ppm(
                FaultKind::NodeCrash,
                1_000_000,
                now,
                node_id,
                u64::from(node_id),
            )
        });

        let k_shards = self.cfg.shards_per_node;
        for s in 0..k_shards {
            if let Some(s_idx) = self.shard_index(node_id, s)
                && let Some(slot) = self.shards.get_mut(s_idx)
            {
                slot.poll_scheduled = false;
                slot.timer_token = None;
                slot.timer_global_ns = u64::MAX;
                let io_opt = slot.io_pool.take();
                if let Some(mut ex) = slot.exec.take() {
                    ex.prepare_hard_crash_forget();
                    mem::forget(ex);
                }
                let _ = io_opt;
            }
        }

        // Cancel all wheel events targeting `node_id`.
        let _ = self.wheel.cancel_matching(|_, ev| ev.targets_node(node_id));

        // Storage & network crash transitions.
        let mut rst_wire = [(
            0u64,
            NetWireEvent::TcpRst {
                dst_sock: 0,
                dst_gen: 0,
            },
        ); 64];
        let rst_cnt = self.fault_bridge.with(|fc| {
            self.storage.crash_node(node_id, now, fc);
            self.net.crash_node(node_id, now, fc, &mut rst_wire)
        });
        for &(at, w_ev) in rst_wire.iter().take(rst_cnt) {
            let _ = self.wheel.push(at, SimEvent::NetWire(w_ev));
        }

        if let Some(np) = self.nodes.get_mut(node_id as usize) {
            np.online = false;
            np.virgin_zeroed = false;
            #[cfg(miri)]
            // SAFETY: All values inside `np.ptr[0..np.cap]` were forgotten above and `np` is offline.
            unsafe {
                crate::sys::miri_mark_uninit(np.ptr.as_ptr().cast::<u8>(), np.cap);
            }
        }

        self.emit_trace_event(
            now,
            "sim.crash_node",
            &[Field::u64("node", u64::from(node_id))],
        );
    }

    /// Reboots a crashed virtual node into its recycled pre-allocated `NodePartition` with zero heap allocation.
    pub fn reboot_node(&mut self, node_id: u16) -> Result<(), AllocError> {
        if self.is_node_online(node_id) {
            return Ok(());
        }
        let now = self.wheel.now_ns();
        if let Some(np) = self.nodes.get_mut(node_id as usize) {
            let skew = np.clock.rate_ppm();
            #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
            let skew_i32 = (skew as i64 - 1_000_000) as i32;
            np.clock.reset_on_reboot(
                now,
                SimClockConfig {
                    boot_offset_ns: 0,
                    skew_ppm: skew_i32,
                },
            );
        }
        self.boot_node_shards(node_id)?;
        self.emit_trace_event(
            now,
            "sim.reboot_node",
            &[Field::u64("node", u64::from(node_id))],
        );
        Ok(())
    }

    /// Repairs all network partitions, switches to `SwarmProfile::healing()`, and flushes buffered TCP streams.
    pub fn heal_network(&mut self) {
        let now = self.wheel.now_ns();
        self.net.heal_all_links();
        self.set_swarm_profile(SwarmProfile::healing());
        let mut flushed = [(
            0u64,
            NetWireEvent::TcpFin {
                dst_sock: 0,
                dst_gen: 0,
            },
        ); 64];
        let n = self
            .fault_bridge
            .with(|fc| self.net.flush_healed_streams(now, fc, &mut flushed));
        for &(at, w_ev) in flushed.iter().take(n) {
            let _ = self.wheel.push(at, SimEvent::NetWire(w_ev));
        }
        self.emit_trace_event(now, "sim.heal_network", &[]);
    }

    /// Runs the discrete-event cluster without `SimSmp` up to `max_time_ns` and `max_events`.
    pub fn run_until(&mut self, max_time_ns: u64, max_events: u64) -> RunOutcome {
        self.run_until_inner::<()>(None, max_time_ns, max_events)
    }

    /// Runs the discrete-event cluster alongside `smp: &SimSmp<'a, T>` up to `max_time_ns` and `max_events`.
    pub fn run_with_smp_until<T: 'a>(
        &mut self,
        smp: &SimSmp<'a, T>,
        max_time_ns: u64,
        max_events: u64,
    ) -> RunOutcome {
        self.run_until_inner(Some(smp), max_time_ns, max_events)
    }

    fn run_until_inner<T: 'a>(
        &mut self,
        smp_opt: Option<&SimSmp<'a, T>>,
        max_time_ns: u64,
        max_events: u64,
    ) -> RunOutcome {
        let mut processed = 0u64;
        if let Some(smp) = smp_opt {
            self.pump_smp(smp);
        }

        while processed < max_events {
            if self.wheel.is_empty() {
                let stalled = self.total_active_tasks();
                if stalled > 0 {
                    return RunOutcome::Deadlocked(self.build_deadlock_report(stalled));
                }
                return RunOutcome::Quiescent {
                    events_processed: processed,
                    now_ns: self.wheel.now_ns(),
                };
            }

            let Some((at_ns, ev)) = self.wheel.pop_up_to(max_time_ns) else {
                return RunOutcome::ReachedLimit {
                    events_processed: processed,
                    now_ns: self.wheel.now_ns(),
                };
            };
            processed = processed.wrapping_add(1);
            self.dispatch_event(at_ns, ev, smp_opt);
            if let Some(smp) = smp_opt {
                self.pump_smp(smp);
            }
        }

        RunOutcome::ReachedLimit {
            events_processed: processed,
            now_ns: self.wheel.now_ns(),
        }
    }

    /// Total active (non-completed) tasks across all online shards in the cluster.
    #[must_use]
    pub fn total_active_tasks(&self) -> u32 {
        let mut sum = 0u32;
        for (node_id, np) in self.nodes.iter().enumerate() {
            if !np.online {
                continue;
            }
            for s in 0..self.cfg.shards_per_node {
                #[allow(clippy::cast_possible_truncation)]
                if let Some(s_idx) = self.shard_index(node_id as u16, s)
                    && let Some(ex) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref())
                {
                    sum = sum.saturating_add(ex.ctx().active_tasks());
                }
            }
        }
        sum
    }

    /// Portable, address-independent 64-bit FNV-1a digest of durable storage, virtual time,
    /// event count, fault journal, and structured `Tracer` records (Proof S2 Gates A & B).
    #[must_use]
    pub fn digest(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        h = fnv_mix_u64(h, self.wheel.now_ns());
        h = fnv_mix_u64(h, self.wheel.total_popped());
        h = fnv_mix_u64(h, self.storage.durable_digest());
        h = fnv_mix_u64(h, self.fault_bridge.with(|fc| fc.digest()));
        h = fnv_mix_u64(h, self.trace_digest());
        h
    }

    /// Portable 64-bit FNV-1a digest of all binary records currently in `self.tracer`.
    #[must_use]
    pub const fn trace_digest(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let stats = self.tracer.stats();
        h = fnv_mix_u64(h, stats.written_events);
        h = fnv_mix_u64(h, stats.dropped_events);
        let (s1, s2) = self.tracer.peek_raw_slices();
        h = fnv_mix_bytes(h, s1);
        h = fnv_mix_bytes(h, s2);
        h
    }

    #[allow(unsafe_code)]
    fn boot_node_shards(&mut self, node_id: u16) -> Result<(), AllocError> {
        let (ptr, cap, virgin, epoch, local_now) = {
            let np = self
                .nodes
                .get_mut(node_id as usize)
                .ok_or(AllocError::OutOfMemory)?;
            let v = np.virgin_zeroed;
            np.virgin_zeroed = false;
            np.boot_epoch = np.boot_epoch.wrapping_add(1);
            (np.ptr, np.cap, v, np.boot_epoch, np.clock.now_instant())
        };

        // SAFETY: `node_id` is currently offline (`exec: None`, `io_pool: None`), so zero live
        // references into `ptr[0..cap]` exist; lifetime is bounded by `'a` (`SimEngine<'a>`).
        let raw_backing: &'a mut [MaybeUninit<u8>] =
            unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), cap) };
        let mut node_arena = Arena::from_raw_parts(raw_backing, Align::PAGE_4K, virgin);

        let bridge_ptr = ptr::from_ref(self.fault_bridge).cast::<()>();
        let k_shards = self.cfg.shards_per_node;

        for s in 0..k_shards {
            let shard_id = ShardId::new(s);
            let derive_tag =
                (u64::from(node_id) << 32) | (u64::from(s) << 16) | u64::from(epoch & 0xFFFF);
            let shard_seed = self.cfg.seed.derive(b"sim.shard", derive_tag);

            let mut scfg = ShardConfig::new(shard_id, shard_seed);
            scfg.node_id = node_id;
            scfg.max_tasks = self.cfg.max_tasks_per_shard;
            scfg.max_scopes = (self.cfg.max_tasks_per_shard / 2).max(8);
            scfg.inline_slabs = InlineSlabConfig::new(
                self.cfg.max_tasks_per_shard,
                (self.cfg.max_tasks_per_shard / 4).max(8),
                8,
            );
            scfg.max_timers = self.cfg.max_timers_per_shard;
            scfg.timer_tick = Duration::from_nanos(1);
            scfg.max_inflight_io = self.cfg.max_io_per_shard;
            scfg.initial_now = local_now;
            scfg.pure_virtual_vruntime = true;
            scfg.register_debug_root = false;
            scfg.cpu_clock_fn = None;

            let exec = ShardExecutor::new_in(&mut node_arena, scfg)
                .map_err(|_| AllocError::OutOfMemory)?;
            exec.set_buggify_hook(true, sim_buggify_hook, bridge_ptr);

            let pool_cfg = IoPoolConfig::page_4k(self.cfg.io_bufs_per_shard, self.cfg.io_buf_size);
            let pool_val =
                IoPool::new_in(&mut node_arena, pool_cfg).map_err(|_| AllocError::OutOfMemory)?;
            let pool_ref: &'a IoPool<'a> = node_arena.alloc_val(pool_val)?;

            if let Some(s_idx) = self.shard_index(node_id, s)
                && let Some(slot) = self.shards.get_mut(s_idx)
            {
                *slot = ShardSimSlot {
                    exec: Some(exec),
                    io_pool: Some(pool_ref),
                    poll_scheduled: false,
                    timer_token: None,
                    timer_global_ns: u64::MAX,
                };
            }
        }

        if let Some(np) = self.nodes.get_mut(node_id as usize) {
            np.online = true;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_event<T: 'a>(&mut self, at_ns: u64, ev: SimEvent, smp_opt: Option<&SimSmp<'a, T>>) {
        match ev {
            SimEvent::ShardPoll { node_id, shard_id } => {
                if let Some(s_idx) = self.shard_index(node_id, shard_id)
                    && let Some(slot) = self.shards.get_mut(s_idx)
                {
                    slot.poll_scheduled = false;
                }
                self.drive_shard_tick(at_ns, node_id, shard_id, &[]);
            }
            SimEvent::TimerWake { node_id, shard_id } => {
                if let Some(s_idx) = self.shard_index(node_id, shard_id)
                    && let Some(slot) = self.shards.get_mut(s_idx)
                {
                    slot.timer_token = None;
                    slot.timer_global_ns = u64::MAX;
                }
                self.drive_shard_tick(at_ns, node_id, shard_id, &[]);
            }
            SimEvent::CqeDeliver {
                node_id,
                shard_id,
                op_key_raw,
                raw_res,
                raw_flags,
            } => {
                let mut cqes = [Completion {
                    user_data: 0,
                    result: Ok(0),
                    flags: CompletionFlags::NONE,
                }; 16];
                let mut cqe_len =
                    decode_sim_cqe(op_key_raw, raw_res, raw_flags).map_or(0usize, |c| {
                        cqes[0] = c;
                        1usize
                    });

                // Batch-coalesce simultaneous CQEs for the same `(node_id, shard_id)` at `at_ns`
                // and optionally permute order under `cqe_permute_ppm`!
                while cqe_len < cqes.len() {
                    if self.wheel.peek_next_ns() != Some(at_ns) {
                        break;
                    }
                    let Some((_, next_ev)) = self.wheel.pop_up_to(at_ns) else {
                        break;
                    };
                    if let SimEvent::CqeDeliver {
                        node_id: n2,
                        shard_id: s2,
                        op_key_raw: k2,
                        raw_res: r2,
                        raw_flags: f2,
                    } = next_ev
                        && n2 == node_id
                        && s2 == shard_id
                    {
                        if let Some(c2) = decode_sim_cqe(k2, r2, f2)
                            && let Some(dst) = cqes.get_mut(cqe_len)
                        {
                            *dst = c2;
                            cqe_len += 1;
                        }
                    } else {
                        // Re-push non-matching same-ns event.
                        let _ = self.wheel.push(at_ns, next_ev);
                        break;
                    }
                }

                if cqe_len > 1 {
                    self.fault_bridge.with(|fc| {
                        let perm_ppm = fc.profile().cqe_permute_ppm;
                        if fc.decide_ppm(
                            FaultKind::CqePermute,
                            perm_ppm,
                            at_ns,
                            node_id,
                            cqe_len as u64,
                        ) && let Some(sub) = cqes.get_mut(..cqe_len)
                        {
                            fc.rng_mut().shuffle(sub);
                        }
                    });
                }

                self.drive_shard_tick(at_ns, node_id, shard_id, cqes.get(..cqe_len).unwrap_or(&[]));
            }
            SimEvent::NetWire(w_ev) => {
                let step = self
                    .fault_bridge
                    .with(|fc| self.net.on_wire_event(at_ns, w_ev, fc));
                self.apply_net_step_output(at_ns, &step);
            }
            SimEvent::SmpDeliver {
                node_id,
                src_shard,
                dst_shard,
            } => {
                if !self.is_node_online(node_id) {
                    return;
                }
                if let Some(smp) = smp_opt
                    && smp.deliver_one(node_id, ShardId::new(src_shard), ShardId::new(dst_shard))
                {
                    self.drive_shard_tick(at_ns, node_id, dst_shard, &[]);
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn drive_shard_tick(&mut self, at_ns: u64, node_id: u16, shard_id: u16, cqes: &[Completion]) {
        let Some(local_now) = self.nodes.get_mut(node_id as usize).and_then(|np| {
            if np.online {
                Some(np.clock.sync_global(at_ns))
            } else {
                None
            }
        }) else {
            return;
        };
        let Some(s_idx) = self.shard_index(node_id, shard_id) else {
            return;
        };

        self.fault_bridge.cur_ns.set(at_ns);
        self.fault_bridge.cur_node.set(node_id);

        let mut cancels: [Option<SlotKey>; 32] = [None; 32];
        let mut cancel_len = 0usize;
        let mut staged = [StagedCapture {
            key: None,
            op: OpDescriptor::Nop,
        }; 64];
        let mut staged_len = 0usize;

        let (still_runnable, next_local_timer) = {
            let Some(exec) = self.shards.get_mut(s_idx).and_then(|sl| sl.exec.as_mut()) else {
                return;
            };
            let _ = exec.advance_time(local_now);
            let _ = exec.reap_completions(cqes);
            let _ = exec.poll_ready_tasks(self.cfg.poll_budget_per_tick);

            while cancel_len < cancels.len() {
                let Some(ck) = exec.pop_cancel_request() else {
                    break;
                };
                if let Some(dst) = cancels.get_mut(cancel_len) {
                    *dst = Some(ck);
                    cancel_len += 1;
                }
            }

            let _ = exec.flush_staged_io(staged.len(), |view| {
                if let Some(dst) = staged.get_mut(staged_len) {
                    *dst = StagedCapture {
                        key: Some(view.key),
                        op: view.submission.op,
                    };
                    staged_len += 1;
                }
            });

            (exec.ctx().runnable_tasks() > 0, exec.next_timer_expiry())
        };

        // Process queued `ASYNC_CANCEL` requests.
        for ck in cancels.iter().take(cancel_len).flatten() {
            self.process_async_cancel(at_ns, node_id, shard_id, *ck);
        }

        // Execute newly flushed staged I/O operations.
        for &item in staged.iter().take(staged_len) {
            if let Some(k) = item.key {
                self.execute_flushed_op(at_ns, node_id, shard_id, s_idx, k, item.op);
            }
        }

        if still_runnable {
            self.schedule_shard_poll(node_id, shard_id, at_ns.saturating_add(50));
        }
        self.sync_shard_timer_wake(at_ns, node_id, shard_id, s_idx, next_local_timer);
    }

    fn process_async_cancel(
        &mut self,
        at_ns: u64,
        node_id: u16,
        shard_id: u16,
        target_key: SlotKey,
    ) {
        let net_cancelled = self.net.cancel_waiter(node_id, shard_id, target_key);
        let raw_target = target_key.to_u64();
        let wheel_cancelled = self.wheel.cancel_matching(|_, ev| {
            matches!(
                *ev,
                SimEvent::CqeDeliver {
                    node_id: n,
                    shard_id: s,
                    op_key_raw: k,
                    ..
                } if n == node_id && s == shard_id && k == raw_target
            )
        }) > 0;

        if net_cancelled || wheel_cancelled {
            self.schedule_cqe(
                at_ns.saturating_add(1),
                node_id,
                shard_id,
                target_key,
                Err(Errno::ECANCELED),
                CompletionFlags::NONE,
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_flushed_op(
        &mut self,
        at_ns: u64,
        node_id: u16,
        shard_id: u16,
        s_idx: usize,
        op_key: SlotKey,
        op: OpDescriptor,
    ) {
        if matches!(op, OpDescriptor::Nop) {
            self.schedule_cqe(
                at_ns.saturating_add(1),
                node_id,
                shard_id,
                op_key,
                Ok(0),
                CompletionFlags::NONE,
            );
            return;
        }
        if let OpDescriptor::AsyncCancel { target_key } = op {
            self.process_async_cancel(at_ns, node_id, shard_id, target_key);
            self.schedule_cqe(
                at_ns.saturating_add(1),
                node_id,
                shard_id,
                op_key,
                Ok(0),
                CompletionFlags::NONE,
            );
            return;
        }

        let is_net = match op {
            OpDescriptor::Accept { .. }
            | OpDescriptor::Connect { .. }
            | OpDescriptor::Send { .. }
            | OpDescriptor::Recv { .. }
            | OpDescriptor::SendTo { .. }
            | OpDescriptor::RecvFrom { .. }
            | OpDescriptor::Shutdown { .. } => true,
            OpDescriptor::Close { handle } => SimNet::is_net_handle(handle),
            _ => false,
        };

        let mut scratch_out = [0u8; 4_096];

        if is_net {
            let net_out = {
                let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                    return;
                };
                let net_ref = &mut self.net;
                let bridge = self.fault_bridge;
                exec.with_inflight_table(|table| {
                    table.with_driver_dma(op_key, |_, mut dma_view| {
                        let dma_in = dma_view.simulated_write_bytes();
                        let out_cap = dma_view.writable_capacity().min(scratch_out.len());
                        let step = bridge.with(|fc| {
                            net_ref.submit_op(
                                node_id,
                                shard_id,
                                at_ns,
                                op_key,
                                &op,
                                dma_in,
                                scratch_out.get_mut(..out_cap).unwrap_or(&mut []),
                                fc,
                            )
                        });
                        if let Some(Some(first_c)) = step.completions.first()
                            && let Ok(n) = first_c.result
                            && out_cap > 0
                        {
                            let len = (n as usize).min(out_cap);
                            let _ = dma_view
                                .write_simulated_read(scratch_out.get(..len).unwrap_or(&[]));
                        }
                        step
                    })
                })
            };
            if let Some(step) = net_out {
                self.apply_net_step_output(at_ns, &step);
            }
            return;
        }

        // Storage execution path.
        let plan_opt = {
            let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                return;
            };
            let storage_ref = &mut self.storage;
            let bridge = self.fault_bridge;
            exec.with_inflight_table(|table| {
                table.with_driver_dma(op_key, |_, mut dma_view| {
                    let dma_addr = dma_view.dma_base_addr();
                    let dma_in = dma_view.initialized_bytes();
                    let out_cap = dma_view.writable_capacity().min(scratch_out.len());
                    let plan = bridge.with(|fc| {
                        storage_ref.execute_op(
                            node_id,
                            at_ns,
                            &op,
                            dma_addr,
                            dma_in,
                            scratch_out.get_mut(..out_cap).unwrap_or(&mut []),
                            fc,
                            op_key,
                        )
                    });
                    if let Ok(n) = plan.result
                        && out_cap > 0
                    {
                        let write_len = if matches!(op, OpDescriptor::Statx { .. }) {
                            256.min(out_cap)
                        } else {
                            (n as usize).min(out_cap)
                        };
                        let _ = dma_view
                            .write_simulated_read(scratch_out.get(..write_len).unwrap_or(&[]));
                    }
                    plan
                })
            })
        };

        if let Some(plan) = plan_opt {
            self.schedule_cqe(
                at_ns.saturating_add(plan.latency_ns),
                node_id,
                shard_id,
                op_key,
                plan.result,
                CompletionFlags::NONE,
            );
        }
    }

    fn apply_net_step_output(&mut self, at_ns: u64, step: &NetStepOutput) {
        for &(deliver_ns, w_ev) in step.wire_events.iter().take(step.wire_len) {
            let _ = self.wheel.push(deliver_ns, SimEvent::NetWire(w_ev));
        }

        let mut scratch_rx = [0u8; 4_096];
        for fill_opt in step.rx_fills.iter().take(step.rx_fill_len) {
            let Some(fill) = *fill_opt else {
                continue;
            };
            let Some(s_idx) = self.shard_index(fill.node_id, fill.shard_id) else {
                continue;
            };
            let res_opt = {
                let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                    continue;
                };
                let net_ref = &mut self.net;
                let bridge = self.fault_bridge;
                exec.with_inflight_table(|table| {
                    table.with_driver_dma(fill.op_key, |_, mut dma_view| {
                        let cap = dma_view.writable_capacity().min(scratch_rx.len());
                        let res = bridge.with(|fc| {
                            net_ref.fulfill_rx_fill(
                                at_ns,
                                fill,
                                scratch_rx.get_mut(..cap).unwrap_or(&mut []),
                                fc,
                            )
                        });
                        if let Ok(n) = res {
                            let len = (n as usize).min(cap);
                            let _ =
                                dma_view.write_simulated_read(scratch_rx.get(..len).unwrap_or(&[]));
                        }
                        res
                    })
                })
            };
            if let Some(res) = res_opt {
                self.drive_shard_tick(
                    at_ns,
                    fill.node_id,
                    fill.shard_id,
                    &[Completion::for_key(fill.op_key, res, CompletionFlags::NONE)],
                );
            }
        }

        for comp_opt in step.completions.iter().take(step.comp_len) {
            let Some(c) = *comp_opt else {
                continue;
            };
            if c.delay_ns == 0 {
                self.drive_shard_tick(
                    at_ns,
                    c.node_id,
                    c.shard_id,
                    &[Completion::for_key(c.op_key, c.result, c.flags)],
                );
            } else {
                self.schedule_cqe(
                    at_ns.saturating_add(c.delay_ns),
                    c.node_id,
                    c.shard_id,
                    c.op_key,
                    c.result,
                    c.flags,
                );
            }
        }
    }

    fn schedule_shard_poll(&mut self, node_id: u16, shard_id: u16, at_ns: u64) {
        let Some(s_idx) = self.shard_index(node_id, shard_id) else {
            return;
        };
        let already = self
            .shards
            .get(s_idx)
            .is_none_or(|sl| sl.poll_scheduled || sl.exec.is_none());
        if already {
            return;
        }
        if self
            .wheel
            .push(at_ns, SimEvent::ShardPoll { node_id, shard_id })
            .is_ok()
            && let Some(sl) = self.shards.get_mut(s_idx)
        {
            sl.poll_scheduled = true;
        }
    }

    fn sync_shard_timer_wake(
        &mut self,
        cur_global_ns: u64,
        node_id: u16,
        shard_id: u16,
        s_idx: usize,
        next_local: Option<Instant>,
    ) {
        let Some(local_target) = next_local else {
            if let Some(old_tok) = self
                .shards
                .get_mut(s_idx)
                .and_then(|sl| sl.timer_token.take())
            {
                let _ = self.wheel.cancel(old_tok);
            }
            if let Some(sl) = self.shards.get_mut(s_idx) {
                sl.timer_global_ns = u64::MAX;
            }
            return;
        };

        let global_target = self
            .nodes
            .get(node_id as usize)
            .map_or(cur_global_ns, |np| {
                np.clock.local_to_global_ceil(cur_global_ns, local_target)
            });

        let cur_armed_ns = self
            .shards
            .get(s_idx)
            .map_or(u64::MAX, |sl| sl.timer_global_ns);
        if cur_armed_ns == global_target
            && self
                .shards
                .get(s_idx)
                .is_some_and(|sl| sl.timer_token.is_some())
        {
            return;
        }

        if let Some(old_tok) = self
            .shards
            .get_mut(s_idx)
            .and_then(|sl| sl.timer_token.take())
        {
            let _ = self.wheel.cancel(old_tok);
        }
        if let Ok(tok) = self
            .wheel
            .push(global_target, SimEvent::TimerWake { node_id, shard_id })
            && let Some(sl) = self.shards.get_mut(s_idx)
        {
            sl.timer_token = Some(tok);
            sl.timer_global_ns = global_target;
        }
    }

    #[allow(clippy::cast_possible_wrap)]
    fn schedule_cqe(
        &mut self,
        deliver_ns: u64,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        result: Result<u32, Errno>,
        flags: CompletionFlags,
    ) {
        let raw_res = match result {
            Ok(n) => (n.min(i32::MAX as u32)) as i32,
            Err(e) => -i32::from(e.as_raw()),
        };
        let _ = self.wheel.push(
            deliver_ns,
            SimEvent::CqeDeliver {
                node_id,
                shard_id,
                op_key_raw: op_key.to_u64(),
                raw_res,
                raw_flags: flags.bits(),
            },
        );
    }

    fn build_deadlock_report(&self, stalled_tasks: u32) -> DeadlockReport {
        let mut all_waiting = [WaitCycleEdge {
            node_id: 0,
            shard_id: 0,
            task_key_raw: 0,
            wait_kind: WaitKind::None,
            resource_id: 0,
        }; 64];
        let mut w_len = 0usize;

        for (node_id, np) in self.nodes.iter().enumerate() {
            if !np.online {
                continue;
            }
            for s in 0..self.cfg.shards_per_node {
                #[allow(clippy::cast_possible_truncation)]
                let n_u16 = node_id as u16;
                let Some(s_idx) = self.shard_index(n_u16, s) else {
                    continue;
                };
                let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                    continue;
                };
                exec.with_task_headers(|headers| {
                    for hdr in headers {
                        if hdr.task_key_raw != 0
                            && hdr.state == TaskExecState::Waiting as u8
                            && w_len < all_waiting.len()
                        {
                            let wr = hdr.wait_reason();
                            if let Some(dst) = all_waiting.get_mut(w_len) {
                                *dst = WaitCycleEdge {
                                    node_id: n_u16,
                                    shard_id: s,
                                    task_key_raw: hdr.task_key_raw,
                                    wait_kind: wr.kind(),
                                    resource_id: wr.primary_id,
                                };
                                w_len += 1;
                            }
                        }
                    }
                });
            }
        }

        // Extract causal wait cycle across `JoinTask`, `SmpCall`, and shard-local sync primitives.
        let mut cycle = [all_waiting[0]; 16];
        let mut cycle_len = 0usize;
        if w_len > 0 {
            let mut visited = [false; 64];
            let mut cur_idx = 0usize;
            while cycle_len < cycle.len() {
                if let Some(&edge) = all_waiting.get(cur_idx)
                    && let Some(dst) = cycle.get_mut(cycle_len)
                {
                    *dst = edge;
                    cycle_len += 1;
                }
                if let Some(v) = visited.get_mut(cur_idx) {
                    if *v {
                        break;
                    }
                    *v = true;
                }
                let Some(cur) = all_waiting.get(cur_idx).copied() else {
                    break;
                };
                let next_opt =
                    find_successor_waiter(all_waiting.get(..w_len).unwrap_or(&[]), cur_idx, cur);
                if let Some(nxt) = next_opt {
                    if visited.get(nxt).copied().unwrap_or(false) {
                        // Trim prefix before `nxt` so `cycle` holds the pure cycle!
                        if let Some(target_edge) = all_waiting.get(nxt).copied()
                            && let Some(pos) = cycle.iter().take(cycle_len).position(|e| {
                                e.task_key_raw == target_edge.task_key_raw
                                    && e.shard_id == target_edge.shard_id
                                    && e.node_id == target_edge.node_id
                            })
                        {
                            let pure_len = cycle_len - pos;
                            for k in 0..pure_len {
                                if let Some(val) = cycle.get(pos + k).copied()
                                    && let Some(d) = cycle.get_mut(k)
                                {
                                    *d = val;
                                }
                            }
                            cycle_len = pure_len;
                        }
                        break;
                    }
                    cur_idx = nxt;
                } else {
                    break;
                }
            }
        }

        DeadlockReport {
            seed: self.cfg.seed,
            at_ns: self.wheel.now_ns(),
            stalled_tasks,
            edges: cycle,
            edge_len: cycle_len,
        }
    }

    fn emit_trace_event(&mut self, at_ns: u64, name: &str, fields: &[Field<'_>]) {
        let _ = self.tracer.clock_mut().sync_global(at_ns);
        let _ = self
            .tracer
            .emit(Level::Info, SpanId::new(1), "rcore::sim", name, fields);
    }

    #[inline]
    const fn shard_index(&self, node_id: u16, shard_id: u16) -> Option<usize> {
        if node_id >= self.cfg.num_nodes || shard_id >= self.cfg.shards_per_node {
            return None;
        }
        Some((node_id as usize) * (self.cfg.shards_per_node as usize) + (shard_id as usize))
    }
}

impl Drop for SimEngine<'_> {
    fn drop(&mut self) {
        // Drop all online `ShardExecutor`s so `WakerRegistry` slots and `InFlightTable` DMA leases
        // are cleanly released before the caller's `Arena`/`Scratch` scope ends.
        for slot in self.shards.iter_mut() {
            drop(slot.exec.take());
            let _ = slot.io_pool.take();
        }
    }
}

#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
fn decode_sim_cqe(op_key_raw: u64, raw_res: i32, raw_flags: u32) -> Option<Completion> {
    let key = SlotKey::from_u64(op_key_raw)?;
    let result = if raw_res >= 0 {
        Ok(raw_res as u32)
    } else {
        Err(Errno::from_raw((-raw_res) as u16))
    };
    Some(Completion::for_key(
        key,
        result,
        CompletionFlags::from_raw(raw_flags),
    ))
}

#[allow(clippy::suspicious_operation_groupings)]
fn find_successor_waiter(
    waiters: &[WaitCycleEdge],
    cur_idx: usize,
    cur: WaitCycleEdge,
) -> Option<usize> {
    match cur.wait_kind {
        WaitKind::JoinTask => waiters.iter().position(|w| {
            w.node_id == cur.node_id
                && w.shard_id == cur.shard_id
                && w.task_key_raw == cur.resource_id
        }),
        WaitKind::SmpCall => {
            #[allow(clippy::cast_possible_truncation)]
            let target_shard = cur.resource_id as u16;
            waiters
                .iter()
                .enumerate()
                .find(|&(i, w)| {
                    i != cur_idx && w.node_id == cur.node_id && w.shard_id == target_shard
                })
                .map(|(i, _)| i)
        }
        WaitKind::Semaphore
        | WaitKind::Mutex
        | WaitKind::Gate
        | WaitKind::ChannelSend
        | WaitKind::ChannelRecv => {
            // Link to another task on the same shard blocked on a different primitive (e.g. holding
            // this Semaphore/Mutex while awaiting SmpCall/Channel/JoinTask!).
            waiters
                .iter()
                .enumerate()
                .find(|&(i, w)| {
                    i != cur_idx
                        && w.node_id == cur.node_id
                        && w.shard_id == cur.shard_id
                        && (w.wait_kind != cur.wait_kind || w.resource_id != cur.resource_id)
                })
                .or_else(|| {
                    waiters
                        .iter()
                        .enumerate()
                        .find(|&(i, w)| i != cur_idx && w.node_id == cur.node_id)
                })
                .map(|(i, _)| i)
        }
        _ => waiters
            .iter()
            .enumerate()
            .find(|&(i, _)| i != cur_idx)
            .map(|(i, _)| i),
    }
}
