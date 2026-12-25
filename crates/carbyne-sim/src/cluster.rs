use core::cell::{Cell, Ref, RefCell, RefMut};
use core::fmt;
use core::future::Future;
use core::mem;

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_collections::{FullError, SlotKey};
use carbyne_io::{
    Completion, CompletionFlags, DirCap, IoPool, IoPoolConfig, OpDescriptor, OrphanedOpen,
    RawIoHandle, STAT_PATH_OFFSET, ShardId, TcpConn, TcpListenerCap, UdpSock,
};
use carbyne_net::SocketAddr;
use carbyne_rand::{Rng, Seed};
use carbyne_runtime::trace::{Field, Level, OverflowPolicy, TraceContext, Tracer};
use carbyne_runtime::{
    BuggifyHook, InlineSlabConfig, ShardConfig, ShardCtx, ShardExecutor, TaskExecState,
    TimerPrecision, WaitKind,
};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Duration, Instant};

use super::clock::{SimClockConfig, SimNodeClock};
use super::fault::{
    FaultController, FaultFilter, FaultKind, RecordedFault, SwarmProfile, Watermarks,
    fnv_mix_bytes, fnv_mix_u64,
};
use super::ipc::SimIpc;
use super::net::{NetStepOutput, NetWireEvent, SimNet, SimNetConfig, SimSocketFactory};
use super::smp::{SimCrashListener, SimSmp};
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
    /// [`ShardConfig::admit_per_tick`] for every shard.
    pub admit_per_tick: u32,
    pub profile: SwarmProfile,
    pub timer_precision: TimerPrecision,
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
            event_wheel_cap: 4_096,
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
            admit_per_tick: ShardConfig::DEFAULT_ADMIT_PER_TICK,
            profile: SwarmProfile::healthy(),
            timer_precision: TimerPrecision::Precise,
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

    /// Configures deterministic timer wakeup precision (e.g., [`TimerPrecision::Coalesced`]
    /// to simulate OS timer coalescing leeway).
    #[must_use]
    #[inline]
    pub const fn with_timer_precision(mut self, precision: TimerPrecision) -> Self {
        self.timer_precision = precision;
        self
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
        result: Result<u32, OsError>,
        raw_flags: u32,
    },

    NetWire(NetWireEvent),

    SmpDeliver {
        node_id: u16,
        src_shard: u16,
        dst_shard: u16,
    },

    NodeResume {
        node_id: u16,
        gap_ns: u64,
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
            | Self::SmpDeliver { node_id, .. }
            | Self::NodeResume { node_id, .. } => node_id == target_node,
            Self::NetWire(_) => false,
        }
    }

    #[inline]
    const fn suspended_defer_node(&self) -> Option<u16> {
        match *self {
            Self::ShardPoll { node_id, .. }
            | Self::TimerWake { node_id, .. }
            | Self::CqeDeliver { node_id, .. }
            | Self::SmpDeliver { node_id, .. } => Some(node_id),
            Self::NetWire(_) | Self::NodeResume { .. } => None,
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

        if self.edge_len == 0 {
            let _ = out.put_slice(b"(stalled awaiting external I/O or unscheduled event)\n");
            return;
        }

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
    cur_ns: Cell<u64>,
    cur_node: Cell<u16>,
    ctrl: Cell<Option<FaultController<'a>>>,
}

impl<'a> FaultBridge<'a> {
    #[inline]
    fn with<R, F: FnOnce(&mut FaultController<'a>) -> R>(&self, f: F) -> R {
        let Some(mut fc) = self.ctrl.take() else {
            carbyne_sys::exit(137);
        };

        let out = f(&mut fc);
        self.ctrl.set(Some(fc));
        out
    }
}

impl BuggifyHook for FaultBridge<'_> {
    fn eval(&self, site: &'static str, _rng: &mut Rng) -> bool {
        let mut site_hash = 0xcbf2_9ce4_8422_2325_u64;
        for &b in site.as_bytes() {
            site_hash ^= u64::from(b);
            site_hash = site_hash.wrapping_mul(0x0100_0000_01b3);
        }

        self.with(|fc| {
            fc.eval_buggify(
                site_hash,
                Instant::from_nanos(self.cur_ns.get()),
                self.cur_node.get(),
            )
        })
    }
}

/// Longest busy spell an [`FaultKind::AdmitHold`] starts.
const MAX_ADMIT_HOLD_NS: u64 = 200_000;

struct ShardSimSlot<'a> {
    exec: Option<ShardExecutor<'a>>,
    io_pool: Option<&'a IoPool<'a>>,
    poll_scheduled: bool,
    timer_token: Option<EventToken>,
    timer_local_ns: u64,
    timer_global_ns: u64,
    /// The shard lets no admission in before this time ([`FaultKind::AdmitHold`]).
    admit_hold_until_ns: u64,
}

struct NodePartition {
    part_bytes: usize,
    online: bool,
    boot_epoch: u32,
    suspended_since_ns: u64,
    suspended_until_ns: u64,
    clock: SimNodeClock,
}

#[derive(Clone, Copy)]
struct StagedCapture {
    key: Option<SlotKey>,
    op: OpDescriptor,
}

/// Multi-node × multi-shard deterministic simulation engine (`carbyne::sim::SimEngine`).
///
/// Multiplexes `M` virtual nodes × `K` virtual shards on 1 OS thread over an Inductive 6-Level
/// Bitmask [`EventWheel`], pairing hostile [`SimNet`] + [`SimStorage`] + [`SimNodeClock`] +
/// [`FaultController`] with hard power-cord-pull node crashes (`0` `Drop` execution!).
pub struct SimEngine<'a> {
    cfg: SimConfig,
    wheel: EventWheel<'a, SimEvent>,
    nodes: &'a mut [NodePartition],
    shards: &'a mut [ShardSimSlot<'a>],

    node_topology: &'a carbyne_runtime::TopologyMap,

    reboot_arena: Arena<'a>,
    smp_listener: Option<&'a dyn SimCrashListener>,
    storage: SimStorage<'a>,
    /// Shared with [`SimSocketFactory`].
    net: &'a RefCell<SimNet<'a>>,
    ipc: SimIpc<'a>,
    fault_bridge: &'a FaultBridge<'a>,
    timer_rng: Rng,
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
    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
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
        let extra_dma_bytes = n_shards
            .saturating_mul(cfg.io_bufs_per_shard as usize)
            .saturating_mul((cfg.io_buf_size as usize).saturating_sub(4_096));
        let part_bytes = cfg
            .node_partition_bytes
            .max(64 * 1024)
            .saturating_add(extra_dma_bytes);

        arena.section("sim.wheel");
        let wheel = EventWheel::new_in(arena, cfg.event_wheel_cap.max(64), 0, SimEvent::SENTINEL)?;
        arena.section("sim.storage");
        let storage = SimStorage::new_in(arena, cfg.storage)?;
        arena.section("sim.net");
        let net = SimNet::new_in(arena, cfg.net)?;
        let net: &'a _ = arena.alloc_val(RefCell::new(net))?;
        arena.section("sim.ipc");
        let ipc = SimIpc::new_in(arena)?;

        arena.section("sim.faults");

        let fc = FaultController::new_in(
            arena,
            cfg.seed,
            cfg.profile,
            cfg.max_recorded_faults,
            cfg.max_buggify_sites,
        )?;

        let fault_bridge: &'a FaultBridge<'a> = arena.alloc_val(FaultBridge {
            cur_ns: Cell::new(0),
            cur_node: Cell::new(0),
            ctrl: Cell::new(Some(fc)),
        })?;

        arena.section("sim.tracer");
        let tracer = Tracer::new_in(
            arena,
            cfg.trace_ring_bytes.max(512),
            SimNodeClock::new(0, SimClockConfig::default()),
            Level::Trace,
            OverflowPolicy::DropNewest,
        )?;

        let mut clock_rng = Rng::from_seed(cfg.seed.derive(b"sim.clocks", 0));
        let max_skew = cfg.profile.clock_max_skew_ppm.unsigned_abs();

        arena.section("sim.nodes");
        let nodes = arena.alloc_with(n_nodes, |i| {
            let skew = if max_skew > 0 {
                let span = u64::from(max_skew) * 2 + 1;
                #[allow(clippy::cast_possible_wrap)]
                let drawn = (clock_rng.range_u64(span).unwrap_or(0) as i64) - i64::from(max_skew);
                drawn as i32
            } else {
                0
            };

            let boot_off = clock_rng.range_u64(5_000_000).unwrap_or(0);
            NodePartition {
                part_bytes,
                online: false,
                boot_epoch: 0,
                suspended_since_ns: 0,
                suspended_until_ns: 0,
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
            }
        })?;

        let shards = arena.alloc_with(total_shards, |_| ShardSimSlot {
            exec: None,
            io_pool: None,
            poll_scheduled: false,
            timer_token: None,
            timer_local_ns: u64::MAX,
            timer_global_ns: u64::MAX,
            admit_hold_until_ns: 0,
        })?;

        let node_topology =
            arena.alloc_val(carbyne_runtime::TopologyMap::uniform(cfg.shards_per_node))?;
        let timer_rng = Rng::from_seed(cfg.seed.derive(b"sim.timer_coalesce", 0));

        let mut engine = Self {
            cfg,
            wheel,
            nodes,
            shards,
            node_topology,
            reboot_arena: Arena::empty(Align::PAGE_4K),
            smp_listener: None,
            storage,
            net,
            ipc,
            fault_bridge,
            timer_rng,
            tracer,
        };

        for node_id in 0..cfg.num_nodes {
            let mut boot_sub = arena
                .split(part_bytes, Align::PAGE_4K)?
                .tagged("node_partition");
            engine.boot_node_shards_in(node_id, &mut boot_sub)?;
        }

        // Pre-carve disjoint `'a` reboot arena capacity (leaving caller headroom in `arena`) so
        // `reboot_node` NEVER aliases any `&'a` references from prior crashed boots (`C2`)!
        let caller_headroom = 128 * 1024usize;
        let avail_for_reboots = arena.remaining().saturating_sub(caller_headroom);
        let desired_reboot_bytes = part_bytes.saturating_mul(4).min(avail_for_reboots);
        let aligned_reboot_bytes = desired_reboot_bytes & !4_095usize;

        if aligned_reboot_bytes >= part_bytes
            && let Ok(reb) = arena.split(aligned_reboot_bytes, Align::PAGE_4K)
        {
            engine.reboot_arena = reb.tagged("reboot_arena");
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
    pub fn net_mut(&mut self) -> RefMut<'_, SimNet<'a>> {
        self.net.borrow_mut()
    }

    #[must_use]
    #[inline]
    pub fn net(&self) -> Ref<'_, SimNet<'a>> {
        self.net.borrow()
    }

    /// Lets tasks on `node_id` open sockets.
    #[must_use]
    pub const fn socket_factory(&self, node_id: u16) -> SimSocketFactory<'a> {
        SimSocketFactory::new(self.net, node_id)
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

    /// Adjusts `node_id`'s oscillator rate skew in parts-per-million (`-250_000..=+250_000`)
    /// and re-synchronizes armed shard timer wakeups on `EventWheel`.
    pub fn set_node_clock_skew_ppm(&mut self, node_id: u16, skew_ppm: i32) {
        let now = self.wheel.now_ns();
        if let Some(np) = self.nodes.get_mut(node_id as usize) {
            np.clock.set_skew_ppm(Instant::from_nanos(now), skew_ppm);
        }

        if self.is_node_online(node_id) {
            for s in 0..self.cfg.shards_per_node {
                let Some(s_idx) = self.shard_index(node_id, s) else {
                    continue;
                };

                let next_local = self
                    .shards
                    .get(s_idx)
                    .and_then(|sl| sl.exec.as_ref())
                    .and_then(ShardExecutor::next_timer_expiry);
                self.sync_shard_timer_wake(now, node_id, s, s_idx, next_local);
            }
        }
    }

    /// Attaches a [`SimCrashListener`] (such as `&'a SimSmp<'a, T>`) so `crash_node` automatically
    /// wipes intra-node SPSC queues and parked waiters (`H1`).
    pub fn attach_smp(&mut self, listener: &'a dyn SimCrashListener) {
        self.smp_listener = Some(listener);
    }

    /// Opens `node_id`'s confined virtual root directory [`DirCap`].
    pub fn open_node_root_dir(&mut self, node_id: u16) -> Result<DirCap, OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.storage.open_root_dir(node_id)
    }

    pub fn bind_tcp_listener(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net.borrow_mut().bind_tcp_listener(node_id, port)
    }

    pub fn bind_tcp_listener_v6(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net.borrow_mut().bind_tcp_listener_v6(node_id, port)
    }

    pub fn bind_tcp_listener_typed(
        &mut self,
        node_id: u16,
        port: u16,
        version: carbyne_net::IpVersion,
    ) -> Result<(TcpListenerCap, SocketAddr), OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net
            .borrow_mut()
            .bind_tcp_listener_typed(node_id, port, version)
    }

    pub fn open_tcp_socket(&mut self, node_id: u16) -> Result<TcpConn, OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net.borrow_mut().open_tcp_socket(node_id)
    }

    pub fn open_tcp_socket_typed(
        &mut self,
        node_id: u16,
        version: carbyne_net::IpVersion,
    ) -> Result<TcpConn, OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net
            .borrow_mut()
            .open_tcp_socket_typed(node_id, version)
    }

    pub fn bind_udp_socket(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net.borrow_mut().bind_udp_socket(node_id, port)
    }

    pub fn bind_udp_socket_v6(
        &mut self,
        node_id: u16,
        port: u16,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net.borrow_mut().bind_udp_socket_v6(node_id, port)
    }

    pub fn bind_udp_socket_typed(
        &mut self,
        node_id: u16,
        port: u16,
        version: carbyne_net::IpVersion,
    ) -> Result<(UdpSock, SocketAddr), OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.net
            .borrow_mut()
            .bind_udp_socket_typed(node_id, port, version)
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

    /// Drains any newly staged SPSC transit messages and sender backpressure wakeups from `smp` onto `EventWheel`.
    pub fn pump_smp<T: 'a>(&mut self, smp: &'a SimSmp<'a, T>) {
        self.smp_listener = Some(smp);
        let now = self.wheel.now_ns();
        while let Some((wnode, wshard)) = smp.pop_woken_sender_shard() {
            self.schedule_shard_poll(wnode, wshard, now.saturating_add(1));
        }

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

            self.push_wheel_checked(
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
    /// - Resets any attached `SimSmp` queues/waiters on `node_id` (`H1`).
    /// - Drops un-`fsync`ed directory dentries (`M1`) and applies `512 B` torn sectors (`M2`) / volatile loss (`M7`).
    /// - Resets all open sockets on `node_id` and schedules `RST` packets to remote peers.
    pub fn crash_node(&mut self, node_id: u16) {
        let Some(is_on) = self.nodes.get(node_id as usize).map(|n| n.online) else {
            return;
        };

        if !is_on {
            return;
        }

        let now = self.wheel.now_ns();
        self.fault_bridge.with(|fc| {
            fc.note_deterministic_event(FaultKind::NodeCrash, Instant::from_nanos(now), node_id);
        });

        if let Some(listener) = self.smp_listener {
            listener.on_node_crash(node_id);
        }

        let k_shards = self.cfg.shards_per_node;
        for s in 0..k_shards {
            if let Some(s_idx) = self.shard_index(node_id, s)
                && let Some(slot) = self.shards.get_mut(s_idx)
            {
                slot.poll_scheduled = false;
                slot.timer_token = None;
                slot.timer_local_ns = u64::MAX;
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

        self.ipc.on_node_crash(node_id);

        // Storage & network crash transitions.
        let mut rst_wire = [(
            0u64,
            NetWireEvent::TcpRst {
                dst_sock: 0,
                dst_gen: 0,
            },
        ); 256];

        let rst_cnt = self.fault_bridge.with(|fc| {
            self.storage
                .crash_node(node_id, Instant::from_nanos(now), fc);
            self.net
                .borrow_mut()
                .crash_node(node_id, now, fc, &mut rst_wire)
        });

        for &(at, w_ev) in rst_wire.iter().take(rst_cnt) {
            self.push_wheel_checked(at, SimEvent::NetWire(w_ev));
        }

        if let Some(np) = self.nodes.get_mut(node_id as usize) {
            np.online = false;
            np.suspended_since_ns = 0;
            np.suspended_until_ns = 0;
        }

        self.emit_trace_event(
            now,
            "sim.crash_node",
            &[Field::u64("node", u64::from(node_id))],
        );
    }

    /// Deterministically suspends `node_id` for `duration` (modeling iOS app freeze / macOS sleep):
    /// freezes all shard execution and the node's monotonic clock while cluster `Boot`/`Wall` time
    /// advances, then delivers [`carbyne_runtime::LifecycleEvent::Resumed`] on wakeup.
    pub fn suspend_node(&mut self, node_id: u16, duration: Duration) -> bool {
        let gap_ns = duration.as_nanos();
        if gap_ns == 0 {
            return false;
        }

        let now = self.wheel.now_ns();
        let Some(np) = self.nodes.get_mut(node_id as usize) else {
            return false;
        };
        if !np.online {
            return false;
        }

        let already_suspended = np.suspended_until_ns > now;
        if !already_suspended {
            let _ = np.clock.sync_global(Instant::from_nanos(now));
            np.suspended_since_ns = now;
        }
        let resume_at = now.saturating_add(gap_ns);
        if resume_at > np.suspended_until_ns {
            np.suspended_until_ns = resume_at;
            self.push_wheel_checked(resume_at, SimEvent::NodeResume { node_id, gap_ns });
        }
        true
    }

    /// Returns `true` if `node_id` is currently suspended via [`Self::suspend_node`].
    #[must_use]
    #[inline]
    pub fn is_node_suspended(&self, node_id: u16) -> bool {
        let now = self.wheel.now_ns();
        self.nodes
            .get(node_id as usize)
            .is_some_and(|n| n.online && n.suspended_until_ns > now)
    }

    /// Returns the cluster boot-clock timestamp for `node_id` (advances even while suspended).
    #[must_use]
    #[inline]
    pub const fn node_boot_time(&self, _node_id: u16) -> Instant {
        Instant::from_nanos(self.wheel.now_ns())
    }

    /// Reboots a crashed virtual node into a fresh disjoint `'a` partition from `reboot_arena` (`C2`).
    pub fn reboot_node(&mut self, node_id: u16) -> Result<(), AllocError> {
        if self.is_node_online(node_id) {
            return Ok(());
        }

        let part_bytes = self
            .nodes
            .get(node_id as usize)
            .map_or(self.cfg.node_partition_bytes, |n| n.part_bytes);
        let mut boot_sub = self
            .reboot_arena
            .split(part_bytes, Align::PAGE_4K)?
            .tagged("node_partition");
        self.reboot_node_in(&mut boot_sub, node_id)
    }

    /// Reboots a crashed virtual node carving its partition explicitly from `boot_arena`.
    pub fn reboot_node_in(
        &mut self,
        boot_arena: &mut Arena<'a>,
        node_id: u16,
    ) -> Result<(), AllocError> {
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

        self.boot_node_shards_in(node_id, boot_arena)?;
        self.emit_trace_event(
            now,
            "sim.reboot_node",
            &[Field::u64("node", u64::from(node_id))],
        );

        Ok(())
    }

    /// Returns the current global simulation [`Instant`].
    #[must_use]
    #[inline]
    pub const fn now(&self) -> Instant {
        Instant::from_nanos(self.wheel.now_ns())
    }

    /// Configures extra directional wire latency on `(src_node -> dst_node)`.
    pub fn set_link_latency(&mut self, src_node: u16, dst_node: u16, extra_latency: Duration) {
        self.net
            .borrow_mut()
            .set_link_latency(src_node, dst_node, extra_latency);
    }

    /// Repairs all network partitions, switches to `SwarmProfile::healing()`, and flushes all buffered TCP streams.
    pub fn heal_network(&mut self) {
        let now = self.wheel.now_ns();
        self.net.borrow_mut().heal_all_links();
        self.set_swarm_profile(SwarmProfile::healing());

        let mut flushed = [(
            0u64,
            NetWireEvent::TcpFin {
                dst_sock: 0,
                dst_gen: 0,
            },
        ); 64];

        loop {
            let n = self.fault_bridge.with(|fc| {
                self.net
                    .borrow_mut()
                    .flush_healed_streams(now, fc, &mut flushed)
            });
            if n == 0 {
                break;
            }

            for &(at, w_ev) in flushed.iter().take(n) {
                self.push_wheel_checked(at, SimEvent::NetWire(w_ev));
            }
        }

        self.emit_trace_event(now, "sim.heal_network", &[]);
    }

    /// Runs the discrete-event cluster without `SimSmp` up to `max_time` and `max_events`.
    pub fn run_until(&mut self, max_time: Instant, max_events: u64) -> RunOutcome {
        self.run_until_inner::<()>(None, max_time.as_nanos(), max_events)
    }

    /// Runs the discrete-event cluster alongside `smp: &'a SimSmp<'a, T>` up to `max_time` and `max_events`.
    pub fn run_with_smp_until<T: 'a>(
        &mut self,
        smp: &'a SimSmp<'a, T>,
        max_time: Instant,
        max_events: u64,
    ) -> RunOutcome {
        self.smp_listener = Some(smp);
        self.run_until_inner(Some(smp), max_time.as_nanos(), max_events)
    }

    fn run_until_inner<T: 'a>(
        &mut self,
        smp_opt: Option<&'a SimSmp<'a, T>>,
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

    /// Portable 64-bit XXH3 digest of all binary records currently in `self.tracer`.
    #[must_use]
    pub fn trace_digest(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let stats = self.tracer.stats();
        h = fnv_mix_u64(h, stats.written_events);
        h = fnv_mix_u64(h, stats.dropped_events);
        let (s1, s2) = self.tracer.peek_raw_slices();
        h = fnv_mix_bytes(h, s1);
        h = fnv_mix_bytes(h, s2);
        h
    }

    fn boot_node_shards_in(
        &mut self,
        node_id: u16,
        node_arena: &mut Arena<'a>,
    ) -> Result<(), AllocError> {
        let (epoch, local_now) = {
            let np = self
                .nodes
                .get_mut(node_id as usize)
                .ok_or(AllocError::OutOfMemory)?;
            np.boot_epoch = np.boot_epoch.wrapping_add(1);
            (np.boot_epoch, np.clock.now_instant())
        };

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
            scfg.admit_per_tick = self.cfg.admit_per_tick;
            scfg.initial_now = local_now;
            scfg.pure_virtual_vruntime = true;
            scfg.register_debug_root = false;
            scfg.cpu_clock_fn = None;

            let exec =
                ShardExecutor::new_in(node_arena, scfg).map_err(|_| AllocError::OutOfMemory)?;
            exec.set_topology(self.node_topology);
            exec.set_buggify_hook(true, self.fault_bridge);

            let pool_cfg = IoPoolConfig::page_4k(self.cfg.io_bufs_per_shard, self.cfg.io_buf_size);
            let pool_val =
                IoPool::new_in(node_arena, pool_cfg).map_err(|_| AllocError::OutOfMemory)?;
            let pool_ref: &'a IoPool<'a> = node_arena.alloc_val(pool_val)?;

            if let Some(s_idx) = self.shard_index(node_id, s)
                && let Some(slot) = self.shards.get_mut(s_idx)
            {
                *slot = ShardSimSlot {
                    exec: Some(exec),
                    io_pool: Some(pool_ref),
                    poll_scheduled: false,
                    timer_token: None,
                    timer_local_ns: u64::MAX,
                    timer_global_ns: u64::MAX,
                    admit_hold_until_ns: 0,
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
        if let Some(target_node) = ev.suspended_defer_node()
            && let Some(node) = self.nodes.get(target_node as usize)
            && node.suspended_until_ns > at_ns
        {
            let resume_at = node.suspended_until_ns;
            self.push_wheel_checked(resume_at.saturating_add(1), ev);
            return;
        }

        match ev {
            SimEvent::NodeResume { node_id, .. } => {
                let Some(node) = self.nodes.get_mut(node_id as usize) else {
                    return;
                };
                if !node.online {
                    node.suspended_since_ns = 0;
                    node.suspended_until_ns = 0;
                    return;
                }
                // Ignore superseded earlier resume events if an overlapping `suspend_node`
                // extended the suspension interval.
                if at_ns < node.suspended_until_ns || node.suspended_until_ns == 0 {
                    return;
                }
                let total_gap_ns = at_ns.saturating_sub(node.suspended_since_ns);
                node.suspended_since_ns = 0;
                node.suspended_until_ns = 0;
                node.clock
                    .apply_suspension(Instant::from_nanos(at_ns), total_gap_ns);

                let gap = Duration::from_nanos(total_gap_ns);
                let k_shards = self.cfg.shards_per_node;
                for s in 0..k_shards {
                    if let Some(s_idx) = self.shard_index(node_id, s)
                        && let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref())
                    {
                        exec.record_resume(gap);
                    }
                    self.schedule_shard_poll(node_id, s, at_ns);
                }
            }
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
                    slot.timer_local_ns = u64::MAX;
                    slot.timer_global_ns = u64::MAX;
                }

                self.drive_shard_tick(at_ns, node_id, shard_id, &[]);
            }
            SimEvent::CqeDeliver {
                node_id,
                shard_id,
                op_key_raw,
                result,
                raw_flags,
            } => {
                let mut cqes = [Completion {
                    user_data: 0,
                    result: Ok(0),
                    flags: CompletionFlags::NONE,
                }; 16];

                let mut cqe_len =
                    decode_sim_cqe(op_key_raw, result, raw_flags).map_or(0usize, |c| {
                        cqes[0] = c;
                        1usize
                    });

                // Batch-coalesce simultaneous CQEs for the same `(node_id, shard_id)` at `at_ns`
                // by peeking first (`M1`: never pop or re-push unrelated events at `at_ns`!).
                while cqe_len < cqes.len() {
                    let matches_same_shard = matches!(
                        self.wheel.peek_at_now(),
                        Some(&SimEvent::CqeDeliver {
                            node_id: n2,
                            shard_id: s2,
                            ..
                        }) if n2 == node_id && s2 == shard_id
                    );

                    if !matches_same_shard {
                        break;
                    }

                    let Some((
                        _,
                        SimEvent::CqeDeliver {
                            op_key_raw: k2,
                            result: r2,
                            raw_flags: f2,
                            ..
                        },
                    )) = self.wheel.pop_up_to(at_ns)
                    else {
                        break;
                    };

                    if let Some(c2) = decode_sim_cqe(k2, r2, f2)
                        && let Some(dst) = cqes.get_mut(cqe_len)
                    {
                        *dst = c2;
                        cqe_len += 1;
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
                            let mut aux = fc.aux_rng(at_ns ^ (u64::from(node_id) << 32));
                            aux.shuffle(sub);
                        }
                    });
                }

                self.drive_shard_tick(at_ns, node_id, shard_id, cqes.get(..cqe_len).unwrap_or(&[]));
            }
            SimEvent::NetWire(w_ev) => {
                let step = self
                    .fault_bridge
                    .with(|fc| self.net.borrow_mut().on_wire_event(at_ns, w_ev, fc));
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
                Some(np.clock.sync_global(Instant::from_nanos(at_ns)))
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

        // A busy spell: the shard queues every admission it reaps and lets none in until the
        // spell ends, as a shard does while it has more work in progress than a tick handles.
        let hold_until = self
            .shards
            .get(s_idx)
            .map_or(0, |sl| sl.admit_hold_until_ns);
        let hold_ppm = self.fault_bridge.with(|fc| fc.profile().admit_hold_ppm);
        let hold_until = if at_ns >= hold_until && hold_ppm > 0 && self.cfg.admit_per_tick > 0 {
            self.fault_bridge.with(|fc| {
                if fc.decide_ppm(
                    FaultKind::AdmitHold,
                    hold_ppm,
                    at_ns,
                    node_id,
                    cqes.len() as u64,
                ) {
                    let spell = fc.rng_mut().range_u64(MAX_ADMIT_HOLD_NS).unwrap_or(0);
                    at_ns.saturating_add(1).saturating_add(spell)
                } else {
                    hold_until
                }
            })
        } else {
            hold_until
        };
        let held = at_ns < hold_until;

        {
            let Some(slot) = self.shards.get_mut(s_idx) else {
                return;
            };

            slot.admit_hold_until_ns = hold_until;
            let Some(exec) = slot.exec.as_mut() else {
                return;
            };

            let _ = exec.advance_time(local_now);
            if held {
                exec.hold_admissions();
            }

            let _ = exec.reap_completions(cqes);
            if !held {
                let _ = exec.admit_completions();
            }

            let (polled, _) = exec.poll_ready_tasks(self.cfg.poll_budget_per_tick);
            exec.report_tick(polled, slot.io_pool, || local_now);
        }

        // Drain ALL queued `ASYNC_CANCEL` requests and ALL staged I/O submissions (`Low` leftover fix).
        let mut cancels: [Option<SlotKey>; 32] = [None; 32];
        loop {
            let mut cancel_len = 0usize;
            {
                let Some(exec) = self.shards.get_mut(s_idx).and_then(|sl| sl.exec.as_mut()) else {
                    return;
                };

                while cancel_len < cancels.len() {
                    let Some(ck) = exec.pop_cancel_request() else {
                        break;
                    };

                    if let Some(dst) = cancels.get_mut(cancel_len) {
                        *dst = Some(ck);
                        cancel_len += 1;
                    }
                }
            }

            if cancel_len == 0 {
                break;
            }

            for ck in cancels.iter().take(cancel_len).flatten() {
                let _ = self.process_async_cancel(at_ns, node_id, shard_id, s_idx, *ck);
            }
        }

        // Close handles left without an owner: `OpenAt2` / `Accept` results on `Zombie` slots (`H2`)
        // and `close_detached`. Cancels go first, since they look for waiters on open sockets.
        while let Some(orphan) = self
            .shards
            .get_mut(s_idx)
            .and_then(|sl| sl.exec.as_mut()?.pop_orphaned_open())
        {
            self.close_orphaned_virtual_handle(at_ns, node_id, orphan);
        }

        let mut staged = [StagedCapture {
            key: None,
            op: OpDescriptor::Nop,
        }; 64];

        loop {
            let mut staged_len = 0usize;
            {
                let Some(exec) = self.shards.get_mut(s_idx).and_then(|sl| sl.exec.as_mut()) else {
                    return;
                };

                let _ = exec.flush_staged_io(staged.len(), |view| {
                    if let Some(dst) = staged.get_mut(staged_len) {
                        *dst = StagedCapture {
                            key: Some(view.key),
                            op: view.submission.op,
                        };

                        staged_len += 1;
                    }
                });
            }

            if staged_len == 0 {
                break;
            }

            for &item in staged.iter().take(staged_len) {
                if let Some(k) = item.key {
                    self.execute_flushed_op(at_ns, node_id, shard_id, s_idx, k, item.op);
                }
            }
        }

        let (still_runnable, waiting, next_local_timer) = {
            let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                return;
            };

            (
                exec.ctx().runnable_tasks() > 0,
                exec.deferred_completions() > 0,
                exec.next_timer_expiry(),
            )
        };

        if still_runnable {
            self.schedule_shard_poll(node_id, shard_id, at_ns.saturating_add(50));
        } else if waiting {
            // Admissions are let in on the next tick, or when the busy spell is over.
            let next = hold_until.max(at_ns.saturating_add(50));
            self.schedule_shard_poll(node_id, shard_id, next);
        }

        self.sync_shard_timer_wake(at_ns, node_id, shard_id, s_idx, next_local_timer);
    }

    fn close_orphaned_virtual_handle(&mut self, at_ns: u64, node_id: u16, orp: OrphanedOpen) {
        let Some(dummy_key) = SlotKey::from_u64(1u64 << 32) else {
            return;
        };

        let raw = RawIoHandle::unpack_virtual_u32(orp.raw_val);
        if SimNet::is_net_handle(raw) {
            let step = self.fault_bridge.with(|fc| {
                self.net.borrow_mut().submit_op(
                    node_id,
                    0,
                    at_ns,
                    dummy_key,
                    &OpDescriptor::Close { handle: raw },
                    &[],
                    &mut [],
                    fc,
                )
            });

            for &(deliver_ns, w_ev) in step.wire_events.iter().take(step.wire_len) {
                self.push_wheel_checked(deliver_ns, SimEvent::NetWire(w_ev));
            }
        } else {
            let _ = self.fault_bridge.with(|fc| {
                self.storage.execute_op(
                    node_id,
                    at_ns,
                    &OpDescriptor::Close { handle: raw },
                    0,
                    &[],
                    &mut [],
                    fc,
                    dummy_key,
                )
            });
        }
    }

    /// Opens a deterministic virtual `SignalCap` on `(node_id, shard_id)`.
    pub fn open_signal_cap(
        &mut self,
        node_id: u16,
        shard_id: ShardId,
        mask: carbyne_runtime::__sim_ipc::signal::SignalSet,
    ) -> Result<carbyne_runtime::__sim_ipc::signal::SignalCap, OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.ipc.open_signal_cap(node_id, shard_id.as_u16(), mask)
    }

    /// Deterministically delivers `info` to any virtual `SignalCap` watching
    /// `info.signal` on `(node_id, shard_id)`.
    pub fn inject_signal(
        &mut self,
        node_id: u16,
        shard_id: ShardId,
        info: carbyne_runtime::__sim_ipc::signal::SignalInfo,
    ) {
        if !self.is_node_online(node_id) {
            return;
        }

        let s_u16 = shard_id.as_u16();
        let at_ns = self.wheel.now_ns();
        let Some((sig_idx, w_shard, op_key, max_bytes)) =
            self.ipc.inject_signal(node_id, s_u16, info)
        else {
            return;
        };

        let Some(s_idx) = self.shard_index(node_id, w_shard) else {
            return;
        };

        let res_opt = {
            let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                return;
            };

            let ipc_ref = &mut self.ipc;
            exec.with_inflight_table(|table| {
                table.with_driver_dma(op_key, |_, mut dma_view| {
                    let cap = (max_bytes as usize).min(dma_view.writable_capacity());
                    dma_view.fill_simulated_read(cap, |dst_buf| {
                        let res = ipc_ref.drain_signal_records(sig_idx, dst_buf);
                        let written = res.map_or(0usize, |n| n as usize);
                        (written, res)
                    })
                })
            })
        };

        if let Some(res) = res_opt {
            self.schedule_cqe(
                at_ns.saturating_add(1),
                node_id,
                w_shard,
                op_key,
                res,
                CompletionFlags::NONE,
            );
        }
    }

    /// Spawns a deterministic virtual `ChildProcess` (`PidFd`) on `node_id`.
    pub fn spawn_virtual_process(
        &mut self,
        node_id: u16,
    ) -> Result<carbyne_runtime::__sim_ipc::process::ChildProcess, OsError> {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.ipc.spawn_virtual_process(node_id)
    }

    /// Transitions a virtual `ChildProcess` to `status`, waking any awaiting
    /// `child.wait(ctx, deadline)`.
    pub fn complete_virtual_process(
        &mut self,
        raw_pidfd: RawIoHandle,
        status: carbyne_runtime::__sim_ipc::process::ExitStatus,
    ) {
        let at_ns = self.wheel.now_ns();
        if let Some(comp) = self.ipc.complete_virtual_process(raw_pidfd, status) {
            self.schedule_cqe(
                at_ns.saturating_add(1),
                comp.node_id,
                comp.shard_id,
                comp.op_key,
                comp.result,
                comp.flags,
            );
        }
    }

    /// Creates a connected virtual `(PipeReadCap, PipeWriteCap)` stream pair on `node_id`.
    pub fn open_pipe_pair(
        &mut self,
        node_id: u16,
    ) -> Result<
        (
            carbyne_runtime::__sim_ipc::process::PipeReadCap,
            carbyne_runtime::__sim_ipc::process::PipeWriteCap,
        ),
        OsError,
    > {
        if !self.is_node_online(node_id) {
            return Err(OsError::from_sim(ErrorKind::NotFound));
        }

        self.ipc.open_pipe_pair(node_id)
    }

    fn process_async_cancel(
        &mut self,
        at_ns: u64,
        node_id: u16,
        shard_id: u16,
        s_idx: usize,
        target_key: SlotKey,
    ) -> Result<u32, OsError> {
        if self
            .net
            .borrow_mut()
            .cancel_waiter(node_id, shard_id, target_key)
            || self.ipc.cancel_waiter(node_id, shard_id, target_key)
        {
            self.schedule_cqe(
                at_ns.saturating_add(1),
                node_id,
                shard_id,
                target_key,
                Err(OsError::from_sim(ErrorKind::Canceled)),
                CompletionFlags::NONE,
            );

            return Ok(0);
        }

        // Already-executed operations keep their real CQEs in `EventWheel` (`H2`: zero SendZc
        // `NOTIF` leaks, zero Open/Accept handle leaks, and exact Linux `-EALREADY` / `-ENOENT`!).
        let still_inflight = self
            .shards
            .get(s_idx)
            .and_then(|sl| sl.exec.as_ref())
            .is_some_and(|ex| ex.with_inflight_table(|t| t.is_submitted_or_zombie(target_key)));
        if still_inflight {
            Err(OsError::from_sim(ErrorKind::Busy))
        } else {
            Err(OsError::from_sim(ErrorKind::NotFound))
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
            let cancel_res = self.process_async_cancel(at_ns, node_id, shard_id, s_idx, target_key);
            self.schedule_cqe(
                at_ns.saturating_add(1),
                node_id,
                shard_id,
                op_key,
                cancel_res,
                CompletionFlags::NONE,
            );

            return;
        }

        let is_ipc = match op {
            OpDescriptor::PollAdd { handle, .. }
            | OpDescriptor::ReadAt { handle, .. }
            | OpDescriptor::WriteAt { handle, .. }
            | OpDescriptor::Close { handle } => SimIpc::is_ipc_handle(handle),
            _ => false,
        };

        if is_ipc {
            let ipc_step = {
                let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                    return;
                };

                let ipc_ref = &mut self.ipc;
                exec.with_inflight_table(|table| {
                    table.with_driver_dma(op_key, |_, mut dma_view| {
                        let out_cap = dma_view.writable_capacity();
                        if out_cap > 0 {
                            dma_view.fill_simulated_read(out_cap, |dst_buf| {
                                let pair =
                                    ipc_ref.submit_op(node_id, shard_id, op_key, &op, &[], dst_buf);
                                let written = match pair.0 {
                                    Some(Ok(n)) => n as usize,
                                    _ => 0,
                                };

                                (written, pair)
                            })
                        } else {
                            let dma_in = dma_view.simulated_write_bytes();
                            ipc_ref.submit_op(node_id, shard_id, op_key, &op, dma_in, &mut [])
                        }
                    })
                })
            };

            if let Some((imm_res_opt, wake_rx_opt)) = ipc_step {
                if let Some(imm_res) = imm_res_opt {
                    self.schedule_cqe(
                        at_ns.saturating_add(1),
                        node_id,
                        shard_id,
                        op_key,
                        imm_res,
                        CompletionFlags::NONE,
                    );
                }

                if let Some((pipe_idx, rx_shard, rx_key, max_b)) = wake_rx_opt
                    && let Some(rx_s_idx) = self.shard_index(node_id, rx_shard)
                {
                    let rx_res_opt = {
                        let Some(rx_exec) =
                            self.shards.get(rx_s_idx).and_then(|sl| sl.exec.as_ref())
                        else {
                            return;
                        };

                        let ipc_ref = &mut self.ipc;
                        rx_exec.with_inflight_table(|table| {
                            table.with_driver_dma(rx_key, |_, mut dma_view| {
                                let cap = (max_b as usize).min(dma_view.writable_capacity());
                                dma_view.fill_simulated_read(cap, |dst_buf| {
                                    let res = ipc_ref.drain_pipe_bytes(pipe_idx, dst_buf);
                                    let written = res.map_or(0usize, |n| n as usize);
                                    (written, res)
                                })
                            })
                        })
                    };

                    if let Some(rx_res) = rx_res_opt {
                        self.schedule_cqe(
                            at_ns.saturating_add(1),
                            node_id,
                            rx_shard,
                            rx_key,
                            rx_res,
                            CompletionFlags::NONE,
                        );
                    }
                }
            }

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
            OpDescriptor::PollAdd { handle, .. } | OpDescriptor::Close { handle } => {
                SimNet::is_net_handle(handle)
            }
            _ => false,
        };

        if is_net {
            let net_out = {
                let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                    return;
                };

                let mut net_ref = self.net.borrow_mut();
                let bridge = self.fault_bridge;
                exec.with_inflight_table(|table| {
                    table.with_driver_dma(op_key, |_, mut dma_view| {
                        let out_cap = dma_view.writable_capacity();
                        if out_cap > 0 {
                            dma_view.fill_simulated_read(out_cap, |dst_buf| {
                                let step = bridge.with(|fc| {
                                    net_ref.submit_op(
                                        node_id,
                                        shard_id,
                                        at_ns,
                                        op_key,
                                        &op,
                                        &[],
                                        dst_buf,
                                        fc,
                                    )
                                });

                                let peer_prefix = matches!(
                                    op,
                                    OpDescriptor::RecvFrom {
                                        with_peer: true,
                                        ..
                                    }
                                );

                                let written = step
                                    .completions
                                    .first()
                                    .and_then(|opt| opt.as_ref())
                                    .and_then(|c| c.result.ok())
                                    .map_or(0usize, |n| {
                                        (n as usize).saturating_add(if peer_prefix {
                                            carbyne_net::SockAddrStorage::SIZE as usize
                                        } else {
                                            0
                                        })
                                    });

                                (written, step)
                            })
                        } else {
                            let dma_in = dma_view.simulated_write_bytes();
                            bridge.with(|fc| {
                                net_ref.submit_op(
                                    node_id,
                                    shard_id,
                                    at_ns,
                                    op_key,
                                    &op,
                                    dma_in,
                                    &mut [],
                                    fc,
                                )
                            })
                        }
                    })
                })
            };

            if let Some(step) = net_out {
                self.apply_net_step_output(at_ns, &step);
            }

            return;
        }

        // Storage execution path (direct in-place `IoBuf` write, zero 4 KiB bounce truncation!).
        let plan_opt = {
            let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                return;
            };

            let storage_ref = &mut self.storage;
            let bridge = self.fault_bridge;
            exec.with_inflight_table(|table| {
                table.with_driver_dma(op_key, |_, mut dma_view| {
                    let dma_addr = dma_view.dma_base_addr();
                    match op {
                        OpDescriptor::ReadAt { len, .. } => {
                            let req = (len as usize).min(dma_view.writable_capacity());
                            dma_view.fill_simulated_read(req, |dst_buf| {
                                let plan = bridge.with(|fc| {
                                    storage_ref.execute_op(
                                        node_id,
                                        at_ns,
                                        &op,
                                        dma_addr,
                                        &[],
                                        dst_buf,
                                        fc,
                                        op_key,
                                    )
                                });

                                let written = plan.result.map_or(0usize, |n| n as usize);
                                (written, plan)
                            })
                        }
                        OpDescriptor::StatAt { .. } | OpDescriptor::Fstat { .. } => {
                            let mut stat_out = [0u8; STAT_PATH_OFFSET];
                            let plan = {
                                let dma_in = dma_view.initialized_bytes();
                                bridge.with(|fc| {
                                    storage_ref.execute_op(
                                        node_id,
                                        at_ns,
                                        &op,
                                        dma_addr,
                                        dma_in,
                                        &mut stat_out,
                                        fc,
                                        op_key,
                                    )
                                })
                            };

                            if plan.result.is_ok() {
                                let _ = dma_view.write_simulated_read(&stat_out);
                            }

                            plan
                        }
                        _ => {
                            let dma_in = dma_view.initialized_bytes();
                            bridge.with(|fc| {
                                storage_ref.execute_op(
                                    node_id,
                                    at_ns,
                                    &op,
                                    dma_addr,
                                    dma_in,
                                    &mut [],
                                    fc,
                                    op_key,
                                )
                            })
                        }
                    }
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
            self.push_wheel_checked(deliver_ns, SimEvent::NetWire(w_ev));
        }

        for fill_opt in step.rx_fills.iter().take(step.rx_fill_len) {
            let Some(fill) = *fill_opt else {
                continue;
            };

            let Some(s_idx) = self.shard_index(fill.node_id, fill.shard_id) else {
                continue;
            };

            let res_opt = if fill.poll {
                Some(Ok(crate::net::POLL_READABLE))
            } else {
                let Some(exec) = self.shards.get(s_idx).and_then(|sl| sl.exec.as_ref()) else {
                    continue;
                };

                let mut net_ref = self.net.borrow_mut();
                let bridge = self.fault_bridge;
                exec.with_inflight_table(|table| {
                    table.with_driver_dma(fill.op_key, |_, mut dma_view| {
                        let prefix = if fill.with_peer {
                            carbyne_net::SockAddrStorage::SIZE as usize
                        } else {
                            0
                        };

                        let cap = (fill.max_len as usize)
                            .saturating_add(prefix)
                            .min(dma_view.writable_capacity());
                        dma_view.fill_simulated_read(cap, |dst_buf| {
                            let res =
                                bridge.with(|fc| net_ref.fulfill_rx_fill(at_ns, fill, dst_buf, fc));
                            let written =
                                res.map_or(0usize, |n| (n as usize).saturating_add(prefix));
                            (written, res)
                        })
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

    #[inline]
    fn push_wheel_checked(&mut self, at_ns: u64, ev: SimEvent) {
        if self.wheel.push(at_ns, ev).is_err() {
            let _ = carbyne_sys::write_stderr_all(
                b"carbyne::sim::cluster EventWheel capacity exceeded (increase SimConfig::event_wheel_cap)\n",
            );

            carbyne_sys::exit(138);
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

        self.push_wheel_checked(at_ns, SimEvent::ShardPoll { node_id, shard_id });
        if let Some(sl) = self.shards.get_mut(s_idx) {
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
                sl.timer_local_ns = u64::MAX;
                sl.timer_global_ns = u64::MAX;
            }

            return;
        };

        let local_ns = local_target.as_nanos();
        let base_global_target = self
            .nodes
            .get(node_id as usize)
            .map_or(cur_global_ns, |np| {
                np.clock.local_to_global_ceil(cur_global_ns, local_target)
            });

        let already_armed = self
            .shards
            .get(s_idx)
            .is_some_and(|sl| sl.timer_token.is_some());
        match self.cfg.timer_precision {
            TimerPrecision::Precise => {
                let cur_armed_ns = self
                    .shards
                    .get(s_idx)
                    .map_or(u64::MAX, |sl| sl.timer_global_ns);
                if already_armed && cur_armed_ns == base_global_target {
                    return;
                }
            }
            TimerPrecision::Coalesced { .. } => {
                let cur_local_ns = self
                    .shards
                    .get(s_idx)
                    .map_or(u64::MAX, |sl| sl.timer_local_ns);
                if already_armed && cur_local_ns == local_ns {
                    return;
                }
            }
        }

        let global_target = match self.cfg.timer_precision {
            TimerPrecision::Precise => base_global_target,
            TimerPrecision::Coalesced { leeway } => {
                // Model XNU's unbounded multi-ms coalescing window even when `leeway` is small
                // so tests catch callers treating `Coalesced` as an upper bound (E14/E28).
                const MIN_COALESCE_WINDOW_NS: u64 = 4_000_000;
                let window_ns = leeway.as_nanos().max(MIN_COALESCE_WINDOW_NS);
                let slack = self
                    .timer_rng
                    .range_u64(window_ns.saturating_add(1))
                    .unwrap_or(0);
                base_global_target.saturating_add(slack)
            }
        };

        if let Some(old_tok) = self
            .shards
            .get_mut(s_idx)
            .and_then(|sl| sl.timer_token.take())
        {
            let _ = self.wheel.cancel(old_tok);
        }

        let Ok(tok) = self
            .wheel
            .push(global_target, SimEvent::TimerWake { node_id, shard_id })
        else {
            let _ = carbyne_sys::write_stderr_all(
                b"carbyne::sim::cluster EventWheel capacity exceeded on TimerWake\n",
            );

            carbyne_sys::exit(138);
        };

        if let Some(sl) = self.shards.get_mut(s_idx) {
            sl.timer_token = Some(tok);
            sl.timer_local_ns = local_ns;
            sl.timer_global_ns = global_target;
        }
    }

    fn schedule_cqe(
        &mut self,
        deliver_ns: u64,
        node_id: u16,
        shard_id: u16,
        op_key: SlotKey,
        result: Result<u32, OsError>,
        flags: CompletionFlags,
    ) {
        self.push_wheel_checked(
            deliver_ns,
            SimEvent::CqeDeliver {
                node_id,
                shard_id,
                op_key_raw: op_key.to_u64(),
                result,
                raw_flags: flags.bits(),
            },
        );
    }

    #[allow(clippy::too_many_lines)]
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

        // Extract causal wait cycle across `JoinTask`, `SmpCall`, and shard-local sync primitives,
        // probing from EVERY waiting task (`0..w_len`) without fabricating edges (`M2`)!
        let mut cycle = [all_waiting[0]; 16];
        let mut cycle_len = 0usize;
        for start_idx in 0..w_len {
            let mut visited = [false; 64];
            let mut path = [all_waiting[0]; 16];
            let mut path_len = 0usize;
            let mut cur_idx = start_idx;
            let mut found_cycle = false;

            while path_len < path.len() {
                if let Some(&edge) = all_waiting.get(cur_idx)
                    && let Some(dst) = path.get_mut(path_len)
                {
                    *dst = edge;
                    path_len += 1;
                }

                if let Some(v) = visited.get_mut(cur_idx) {
                    *v = true;
                }

                let Some(cur) = all_waiting.get(cur_idx).copied() else {
                    break;
                };

                let Some(nxt) =
                    find_successor_waiter(all_waiting.get(..w_len).unwrap_or(&[]), cur_idx, cur)
                else {
                    break;
                };

                if visited.get(nxt).copied().unwrap_or(false) {
                    if let Some(target_edge) = all_waiting.get(nxt).copied()
                        && let Some(pos) = path.iter().take(path_len).position(|e| {
                            e.task_key_raw == target_edge.task_key_raw
                                && e.shard_id == target_edge.shard_id
                                && e.node_id == target_edge.node_id
                        })
                    {
                        let pure_len = path_len - pos;
                        for k in 0..pure_len {
                            if let Some(val) = path.get(pos + k).copied()
                                && let Some(d) = cycle.get_mut(k)
                            {
                                *d = val;
                            }
                        }

                        cycle_len = pure_len;
                        found_cycle = true;
                    }

                    break;
                }

                cur_idx = nxt;
            }

            if found_cycle {
                break;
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
        let _ = self
            .tracer
            .clock_mut()
            .sync_global(Instant::from_nanos(at_ns));
        let _ = self.tracer.emit(
            Level::Info,
            &TraceContext::NONE,
            "carbyne::sim",
            name,
            fields,
        );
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

fn decode_sim_cqe(
    op_key_raw: u64,
    result: Result<u32, OsError>,
    raw_flags: u32,
) -> Option<Completion> {
    let key = SlotKey::from_u64(op_key_raw)?;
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
                .map(|(i, _)| i)
        }
        _ => None,
    }
}
