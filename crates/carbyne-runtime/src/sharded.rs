#![forbid(unsafe_code)]

//! Multi-core share-nothing runtime launcher (`ShardedMaps`, `ShardedRuntime` & `ShardRuntime`).
//!
//! Spawns `1..=N` freestanding shard threads on explicit guard-paged [`ThreadStack`]s, wires
//! per-shard [`IoPool`]s, the `128 B`-isolated [`SmpMesh`], and portable [`SharedTcpListener`]s,
//! and enforces a two-phase shutdown rendezvous so no peer ever wakes a torn-down reactor.

use core::fmt::{self, Write as _};
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::platform::{self, OsReactor, OsReactorConfig, ShardedPlatformConfig, SharedTcpListener};
use crate::sync::smp::{SmpEndpoint, SmpLocal, SmpMesh};
use crate::thread::{
    DEFAULT_THREAD_STACK_BYTES, ThreadConfig, ThreadError, ThreadStack, scope as thread_scope,
};
use carbyne_alloc::{
    Align, AllocError, Arena, GuardPolicy, HugePagePolicy, MapConfig, MapError, MemoryMap,
    PrefaultPolicy,
};
use carbyne_bytes::InlineStr;
use carbyne_collections::{FixedVec, FullError};
use carbyne_io::{IoPool, IoPoolConfig, IoPoolError, ShardId, TcpListenerCap};
use carbyne_rand::Seed;
use carbyne_sys::os::wait::WaitBarrier;
use carbyne_sys::topology::{
    CoreInfo, MAX_SHARDS, SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap,
};
use carbyne_sys::{OsError, ProcessArgs};
use carbyne_time::OsClock;

use crate::scope::TaskHandle;
use crate::{BufRegMode, RuntimeError, ShardConfig, ShardCtx, TimerPrecision};

/// Errors returned when launching or running a multi-core [`ShardedRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardedError {
    /// Coordinator `Arena` ran out of space for `SmpMesh` or shard result slots.
    MeshAlloc(AllocError),

    /// Topology discovery or thread affinity syscall failed.
    Topology(OsError),

    /// Mapping a worker `ThreadStack` or NUMA-local shard `MemoryMap` failed.
    Map(MapError),

    /// Spawning or joining a worker thread failed.
    Thread(ThreadError),

    /// Per-shard `UringReactor` initialization failed (e.g. `RuntimeError::UnsupportedKernel`).
    Reactor { shard: ShardId, err: RuntimeError },

    /// Per-shard `IoPool` allocation or registration failed.
    IoPool { shard: ShardId, err: IoPoolError },

    /// User shard workload returned `Err(err)`.
    Workload { shard: ShardId, err: OsError },
}

impl fmt::Display for ShardedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MeshAlloc(e) => write!(f, "SMP mesh allocation failed: {e}"),
            Self::Topology(e) => write!(f, "topology discovery failed: {e}"),
            Self::Map(e) => write!(f, "shard memory map failed: {e}"),
            Self::Thread(e) => write!(f, "shard worker thread failed: {e}"),
            Self::Reactor { shard, err } => {
                write!(f, "shard {} reactor init failed: {err}", shard.as_u16())
            }
            Self::IoPool { shard, err } => {
                write!(f, "shard {} IoPool init failed: {err}", shard.as_u16())
            }
            Self::Workload { shard, err } => {
                write!(f, "shard {} workload failed: {err}", shard.as_u16())
            }
        }
    }
}

impl core::error::Error for ShardedError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::MeshAlloc(e) => Some(e),
            Self::Topology(e) => Some(e),
            Self::Map(e) => Some(e),
            Self::Thread(e) => Some(e),
            Self::Reactor { err, .. } => Some(err),
            Self::IoPool { err, .. } => Some(err),
            Self::Workload { err, .. } => Some(err),
        }
    }
}

impl From<AllocError> for ShardedError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::MeshAlloc(err)
    }
}

impl From<MapError> for ShardedError {
    #[inline]
    fn from(err: MapError) -> Self {
        Self::Map(err)
    }
}

impl From<ThreadError> for ShardedError {
    #[inline]
    fn from(err: ThreadError) -> Self {
        Self::Thread(err)
    }
}

/// Explicit configuration for launching a multi-core [`ShardedRuntime`].
#[derive(Debug, Clone, Copy)]
pub struct ShardedConfig {
    /// Explicit topology override (`None` discovers hardware topology clamped to `num_shards`).
    pub topology: Option<TopologyMap>,

    /// Explicit requested shard count (`>= 1`, e.g. `topology.performance_cores()`). No hidden
    /// default-to-all-cores policy exists.
    pub num_shards: u16,

    /// Base OS page size (`>= 4096`, e.g. `carbyne_sys::os::mem::page_size()`).
    pub page_size: usize,

    /// Usable bytes mapped & pre-faulted per shard *after* pinning to that shard's CPU core.
    pub shard_arena_bytes: usize,

    /// Usable downward stack bytes per worker thread (`>= 16 KiB`, surrounded by `PROT_NONE` guards).
    pub thread_stack_bytes: usize,

    /// Bounded SPSC ring capacity per `(src, dst)` shard pair in `SmpMesh` (power-of-two `>= 2`).
    pub smp_ring_capacity: u32,

    /// Template per-shard `OsReactorConfig` (`shard_id` and derived `seed` are specialized per shard).
    pub reactor: OsReactorConfig,

    /// Optional per-shard `IoPool` carved in each shard's `MemoryMap` and registered on its reactor.
    pub io_pool: Option<IoPoolConfig>,

    pub(crate) platform: ShardedPlatformConfig,
}

impl ShardedConfig {
    /// Production multi-core configuration with explicit `num_shards` and `timer_precision`
    /// (`16 MiB` arena per shard).
    #[must_use]
    pub fn for_args(
        _args: &ProcessArgs,
        num_shards: u16,
        base_seed: Seed,
        timer_precision: TimerPrecision,
    ) -> Self {
        Self::with_page_size(
            carbyne_sys::os::mem::page_size(),
            num_shards,
            base_seed,
            timer_precision,
        )
    }

    #[must_use]
    pub const fn with_page_size(
        page_size: usize,
        num_shards: u16,
        base_seed: Seed,
        timer_precision: TimerPrecision,
    ) -> Self {
        let shard_cfg = ShardConfig::new(ShardId::ZERO, base_seed);
        Self {
            topology: None,
            num_shards: if num_shards == 0 { 1 } else { num_shards },
            page_size,
            shard_arena_bytes: 16 * 1024 * 1024,
            thread_stack_bytes: DEFAULT_THREAD_STACK_BYTES,
            smp_ring_capacity: 256,
            reactor: OsReactorConfig::new(shard_cfg, timer_precision),
            io_pool: Some(IoPoolConfig::page_4k(64, 4096)),
            platform: ShardedPlatformConfig::default_cfg(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_num_shards(mut self, num_shards: u16) -> Self {
        self.num_shards = if num_shards == 0 { 1 } else { num_shards };
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_topology(mut self, topology: TopologyMap) -> Self {
        self.topology = Some(topology);
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_shard_arena_bytes(mut self, bytes: usize) -> Self {
        self.shard_arena_bytes = bytes;
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_smp_capacity(mut self, cap: u32) -> Self {
        self.smp_ring_capacity = cap;
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_io_pool(mut self, pool: Option<IoPoolConfig>) -> Self {
        self.io_pool = pool;
        self
    }
}

/// Headroom added to a measured runtime footprint for the per-shard SMP endpoint and for
/// alignment differences between the probe map and a real shard map.
const RUNTIME_MEASURE_SLACK_BYTES: usize = 4096;

impl ShardedConfig {
    /// Measures the arena bytes the runtime itself carves in each shard for this configuration:
    /// the reactor, the executor, and the optional `IoPool`.
    ///
    /// It builds them once in a lazily mapped probe arena and drops them again, so the answer
    /// follows the real constructors instead of a formula. Add what the application carves
    /// (pools, routers, TLS state) to get `shard_arena_bytes`.
    pub fn measure_runtime_bytes(&self, clock: OsClock) -> Result<usize, ShardedError> {
        let mut probe_bytes = 64 * 1024 * 1024usize;
        loop {
            match self.measure_runtime_bytes_in(clock, probe_bytes) {
                Ok(Some(bytes)) => return Ok(bytes),
                Ok(None) if probe_bytes < (1 << 40) => probe_bytes *= 4,
                Ok(None) => return Err(ShardedError::Map(MapError::InvalidSize)),
                Err(err) => return Err(err),
            }
        }
    }

    /// `Ok(None)` means the probe arena was too small.
    fn measure_runtime_bytes_in(
        &self,
        clock: OsClock,
        probe_bytes: usize,
    ) -> Result<Option<usize>, ShardedError> {
        let mcfg = MapConfig {
            page_size: self.page_size,
            min_align: Align::PAGE_4K,
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            prefault: PrefaultPolicy::Lazy,
            lock_in_ram: false,
            exclude_core_dump: true,
        };

        let mut map = MemoryMap::with_config(probe_bytes, mcfg)?;
        let mut arena = map.arena();
        let before = arena.remaining();

        // A probe must not appear in the process-wide debug root.
        let mut rcfg = self.reactor;
        rcfg.shard.register_debug_root = false;
        let reactor = match OsReactor::new_in(&mut arena, clock, rcfg) {
            Ok(reactor) => reactor,
            Err(RuntimeError::Alloc(AllocError::OutOfMemory)) => return Ok(None),
            Err(err) => {
                return Err(ShardedError::Reactor {
                    shard: ShardId::ZERO,
                    err,
                });
            }
        };

        if let Some(pcfg) = self.io_pool {
            let pool = match IoPool::new_in(&mut arena, pcfg) {
                Ok(pool) => pool,
                Err(IoPoolError::Alloc(AllocError::OutOfMemory)) => return Ok(None),
                Err(err) => {
                    return Err(ShardedError::IoPool {
                        shard: ShardId::ZERO,
                        err,
                    });
                }
            };

            if arena.alloc_val(pool).is_err() {
                return Ok(None);
            }
        }

        let used = before - arena.remaining();
        drop(reactor);
        Ok(Some(used.saturating_add(RUNTIME_MEASURE_SLACK_BYTES)))
    }
}

fn resolve_topology(config: &ShardedConfig) -> Result<TopologyMap, ShardedError> {
    let cap = config.num_shards.max(1);
    config.topology.map_or_else(
        || {
            let tcfg = TopologyConfig::physical_cores_only().with_max_shards(cap);
            Ok(carbyne_sys::os::topology::discover(tcfg))
        },
        |mut t| {
            if cap < t.num_shards() {
                t = TopologyMap::from_cores(
                    t.cores_slice(),
                    TopologyConfig::physical_cores_only()
                        .with_smt(true)
                        .with_max_shards(cap),
                );
            }

            Ok(t)
        },
    )
}

/// Reusable, pre-faulted NUMA-local per-shard [`MemoryMap`]s + guard-paged worker [`ThreadStack`]s.
///
/// Reserving `ShardedMaps` once up front gives all `N` shard arenas a single shared lifetime `'s`,
/// allowing zero-copy [`carbyne_io::ForeignIoBuf<'s>`] and [`carbyne_io::ForeignLease<'s, T>`] values
/// to traverse [`SmpMesh<'s, M>`] across shards in 100% safe Rust and reuse mappings across runs!
pub struct ShardedMaps {
    topology: TopologyMap,
    coord_map: MemoryMap,
    shard_maps: [Option<MemoryMap>; MAX_SHARDS],
    worker_stacks: [Option<ThreadStack>; MAX_SHARDS],
}

impl fmt::Debug for ShardedMaps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedMaps")
            .field("num_shards", &self.topology.num_shards())
            .field("coord_capacity", &self.coord_map.capacity())
            .finish_non_exhaustive()
    }
}

struct NumaMapInitConfig<'a> {
    topology: &'a TopologyMap,
    shard_bytes: usize,
    page_size: usize,
    platform: ShardedPlatformConfig,
}

impl ShardedMaps {
    /// Discovers hardware topology, allocates `N - 1` guard-paged [`ThreadStack`]s, and maps +
    /// pre-faults every shard's [`MemoryMap`] on its worker thread (with Linux NUMA first-touch
    /// pinning when enabled).
    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub fn new_numa_local(
        coord_arena_bytes: usize,
        config: &ShardedConfig,
    ) -> Result<Self, ShardedError> {
        let topology = resolve_topology(config)?;
        let num_shards = topology.num_shards().clamp(1, MAX_SHARDS as u16);
        let n = num_shards as usize;

        let coord_map = MemoryMap::with_config(
            coord_arena_bytes.max(512 * 1024),
            MapConfig::for_page_size(config.page_size),
        )?;

        let mut worker_stacks: [Option<ThreadStack>; MAX_SHARDS] = [const { None }; MAX_SHARDS];
        for slot in worker_stacks.iter_mut().take(n.saturating_sub(1)) {
            *slot = Some(ThreadStack::new(
                config.thread_stack_bytes,
                config.page_size,
            )?);
        }

        let _restore = platform::enter_caller_runtime_guard(&config.platform, false)
            .map_err(ShardedError::Topology)?;

        let init_cfg = NumaMapInitConfig {
            topology: &topology,
            shard_bytes: config.shard_arena_bytes,
            page_size: config.page_size,
            platform: config.platform,
        };

        let cfg_ref = &init_cfg;

        let shard_maps = thread_scope(
            |s| -> Result<[Option<MemoryMap>; MAX_SHARDS], ShardedError> {
                let mut handles: [Option<
                    crate::thread::ScopeJoinHandle<'_, Result<MemoryMap, ShardedError>>,
                >; MAX_SHARDS] = [const { None }; MAX_SHARDS];
                for (w_idx, st_opt) in worker_stacks
                    .iter_mut()
                    .take(n.saturating_sub(1))
                    .enumerate()
                {
                    let Some(st_ref) = st_opt.as_mut() else {
                        continue;
                    };

                    let sid = ShardId::new((w_idx + 1) as u16);
                    let h = s
                        .spawn(st_ref, ThreadConfig::new(), move || {
                            map_one_shard_numa(sid, cfg_ref)
                        })
                        .map_err(|(e, _)| ShardedError::Thread(e))?;
                    if let Some(dst) = handles.get_mut(w_idx) {
                        *dst = Some(h);
                    }
                }

                let mut maps: [Option<MemoryMap>; MAX_SHARDS] = [const { None }; MAX_SHARDS];
                let res0 = map_one_shard_numa(ShardId::ZERO, cfg_ref);
                let mut first_err: Option<ShardedError> = None;

                match res0 {
                    Ok(m) => {
                        if let Some(dst) = maps.first_mut() {
                            *dst = Some(m);
                        }
                    }
                    Err(e) => first_err = Some(e),
                }

                for (w_idx, h_opt) in handles.into_iter().take(n.saturating_sub(1)).enumerate() {
                    if let Some(h) = h_opt {
                        match h.join() {
                            Ok(Ok(m)) => {
                                if let Some(dst) = maps.get_mut(w_idx + 1) {
                                    *dst = Some(m);
                                }
                            }
                            Ok(Err(e)) => {
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                            Err(e) => {
                                if first_err.is_none() {
                                    first_err = Some(ShardedError::Thread(e));
                                }
                            }
                        }
                    }
                }

                if let Some(err) = first_err {
                    return Err(err);
                }

                Ok(maps)
            },
        )?;

        Ok(Self {
            topology,
            coord_map,
            shard_maps,
            worker_stacks,
        })
    }

    #[must_use]
    #[inline]
    pub const fn topology(&self) -> &TopologyMap {
        &self.topology
    }

    /// Writes a memory-ledger snapshot of the coordinator map and every shard map (labelled
    /// `coord`, `shard0`, ...). Writes nothing unless `carbyne-alloc/mem-ledger` is enabled.
    pub fn write_mem_ledger(&self, seq: u64, t_ns: u64, emit: &mut dyn FnMut(&[u8])) {
        self.coord_map
            .ledger()
            .write_jsonl("coord", seq, t_ns, emit);
        for (idx, map) in self.shard_maps.iter().enumerate() {
            if let Some(map) = map {
                let mut label = InlineStr::<16>::new();
                let _ = write!(label, "shard{idx}");
                map.ledger().write_jsonl(label.as_str(), seq, t_ns, emit);
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn num_shards(&self) -> u16 {
        self.topology.num_shards()
    }
}

fn map_one_shard_numa(
    sid: ShardId,
    cfg: &NumaMapInitConfig<'_>,
) -> Result<MemoryMap, ShardedError> {
    let core = cfg
        .topology
        .core_for_shard(sid)
        .ok_or_else(|| ShardedError::Topology(OsError::invalid_input()))?;
    platform::apply_shard_affinity(&cfg.platform, core).map_err(ShardedError::Topology)?;

    let mcfg = MapConfig {
        page_size: cfg.page_size,
        min_align: Align::PAGE_4K,
        guard: GuardPolicy::Pages(1),
        huge_pages: HugePagePolicy::Transparent,
        prefault: PrefaultPolicy::PopulateWrite,
        lock_in_ram: false,
        exclude_core_dump: true,
    };

    MemoryMap::with_config(cfg.shard_bytes, mcfg).map_err(ShardedError::Map)
}

/// Per-shard runtime environment passed by value to the workload closure on each worker thread.
///
/// `'s` is the unified lifetime of [`ShardedMaps`], shared across this shard's
/// [`Arena<'s>`], [`IoPool<'s>`], [`SmpMesh<'s, M>`], and [`TopologyMap`].
pub struct ShardRuntime<'s, M> {
    shard_id: ShardId,
    core_info: CoreInfo,
    topology: &'s TopologyMap,
    endpoint: &'s SmpEndpoint<'s, 's, M>,
    reactor: OsReactor<'s>,
    io_pool: Option<&'s IoPool<'s>>,
    buf_reg_mode: BufRegMode,
    arena: Arena<'s>,
}

impl<M> fmt::Debug for ShardRuntime<'_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardRuntime")
            .field("shard_id", &self.shard_id)
            .field("core_info", &self.core_info)
            .field("buf_reg_mode", &self.buf_reg_mode)
            .finish_non_exhaustive()
    }
}

impl<'s, M: Send + 's> ShardRuntime<'s, M> {
    #[must_use]
    #[inline]
    pub const fn shard_id(&self) -> ShardId {
        self.shard_id
    }

    #[must_use]
    #[inline]
    pub const fn core_info(&self) -> &CoreInfo {
        &self.core_info
    }

    #[must_use]
    #[inline]
    pub const fn topology(&self) -> &'s TopologyMap {
        self.topology
    }

    #[must_use]
    #[inline]
    pub const fn ctx(&self) -> ShardCtx<'s> {
        self.reactor.ctx()
    }

    /// `Copy`, `!Send` shard-local SPSC mesh handle (`stage_send`, `send`, `recv`, `recv_any`).
    #[must_use]
    #[inline]
    pub const fn smp(&self) -> SmpLocal<'s, 's, 's, M> {
        self.endpoint.local()
    }

    #[must_use]
    #[inline]
    pub const fn mesh(&self) -> &'s SmpMesh<'s, M> {
        self.endpoint.mesh()
    }

    #[must_use]
    #[inline]
    pub const fn io_pool(&self) -> Option<&'s IoPool<'s>> {
        self.io_pool
    }

    #[must_use]
    #[inline]
    pub const fn buf_reg_mode(&self) -> BufRegMode {
        self.buf_reg_mode
    }

    /// Allocates a shard-local `'s` value inside this shard's remaining NUMA-local [`Arena`].
    #[inline]
    pub fn alloc_local<T>(&mut self, val: T) -> Result<&'s mut T, AllocError> {
        self.arena.alloc_val(val)
    }

    /// Remaining NUMA-local pre-faulted [`Arena`] for carving shard-local `TaskPool`s, `Semaphore`s,
    /// `Gate`s, `ProvidedBufGroup`s, or application tables.
    #[inline]
    pub const fn arena_mut(&mut self) -> &mut Arena<'s> {
        &mut self.arena
    }

    #[must_use]
    #[inline]
    pub const fn reactor(&self) -> &OsReactor<'s> {
        &self.reactor
    }

    #[inline]
    pub const fn reactor_mut(&mut self) -> &mut OsReactor<'s> {
        &mut self.reactor
    }

    /// Attaches a multi-shard [`SharedTcpListener`] to this shard and returns its [`TcpListenerCap`].
    ///
    /// On Linux, each shard binds its own `SO_REUSEPORT` socket to the listener's resolved address.
    /// On Darwin, shards share the single listening socket and coordinate an accept token across
    /// active shard kqueues.
    #[inline]
    pub fn attach_tcp_listener(
        &mut self,
        shared: &'s SharedTcpListener,
    ) -> Result<TcpListenerCap, OsError> {
        platform::attach_shared_tcp_listener(&mut self.reactor, self.shard_id, shared)
    }

    /// Spawns a shard-local task onto this shard's default `SchedGroup`.
    #[inline]
    pub fn spawn<F>(&self, fut: F) -> Result<TaskHandle<'s>, FullError<F>>
    where
        F: Future<Output = ()> + 's,
    {
        self.reactor.spawn(fut)
    }

    /// Drives this shard's 5-stage `OsReactor` + `SmpMesh` loop until all local tasks and I/O complete.
    pub fn run_until_done(&mut self) -> Result<u64, OsError> {
        self.reactor.run_until_done()
    }

    /// Drives this shard's reactor loop until [`SmpMesh::request_shutdown`] is signaled AND all
    /// local tasks, in-flight I/O, and outbound SPSC messages have drained.
    pub fn run_until_mesh_shutdown(&mut self) -> Result<u64, OsError> {
        let mut ticks = 0u64;
        loop {
            if self.endpoint.mesh().is_shutdown_requested() && self.reactor.is_quiescent() {
                return Ok(ticks);
            }

            let _ = self.reactor.tick_for_mesh(true)?;
            ticks = ticks.wrapping_add(1);
        }
    }
}

enum ShardOutcome<R> {
    Ok(R),
    InitErr(ShardedError),
    InitAborted,
    WorkErr(ShardedError),
}

struct SharedLaunchState<'s, M> {
    topology: &'s TopologyMap,
    mesh: &'s SmpMesh<'s, M>,
    clock: OsClock,
    config: ShardedConfig,
    ready_barrier: WaitBarrier,
    done_barrier: WaitBarrier,
    teardown_barrier: WaitBarrier,
    has_init_err: AtomicBool,
    finished_count: AtomicU32,
}

/// Multi-core hardware shard launcher (`carbyne::rt::ShardedRuntime`).
pub struct ShardedRuntime;

impl fmt::Debug for ShardedRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedRuntime").finish()
    }
}

impl ShardedRuntime {
    /// Runs `shard_fn` across all `N` pre-faulted NUMA-local shards in `maps` (`Shard 0` on the
    /// calling thread + `Shards 1..N` on `clone3` threads), returning `&'s mut [R]`.
    ///
    /// Because `'s` is the concrete borrow lifetime of `maps`, `M` can carry zero-copy
    /// [`carbyne_io::ForeignIoBuf<'s>`] or [`carbyne_io::ForeignLease<'s, T>`] handles directly!
    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub fn run_with_maps<'s, M, R, F>(
        maps: &'s mut ShardedMaps,
        clock: OsClock,
        config: &ShardedConfig,
        shard_fn: F,
    ) -> Result<&'s mut [R], ShardedError>
    where
        M: Send + 's,
        R: Send + 's,
        F: Fn(&mut ShardRuntime<'s, M>) -> Result<R, OsError> + Sync,
    {
        let num_shards = maps.topology.num_shards().clamp(1, MAX_SHARDS as u16);
        let n = num_shards as usize;
        let mut coord_arena = maps.coord_map.arena();
        let mut out_vec = FixedVec::<R>::new_in(&mut coord_arena, n)?;

        Self::run_with_maps_inner(
            &maps.topology,
            &mut coord_arena,
            &mut maps.shard_maps,
            &mut maps.worker_stacks,
            &mut out_vec,
            clock,
            config,
            shard_fn,
        )?;

        Ok(out_vec.into_slice())
    }

    /// One-shot convenience launcher mapping NUMA-local [`ShardedMaps`] automatically, executing
    /// `shard_fn`, and storing the `N` per-shard outputs directly into `out_arena`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn run<'out, M, R, F>(
        out_arena: &mut Arena<'out>,
        clock: OsClock,
        config: ShardedConfig,
        shard_fn: F,
    ) -> Result<&'out mut [R], ShardedError>
    where
        M: Send + 'static,
        R: Send + 'static,
        F: for<'s> Fn(&mut ShardRuntime<'s, M>) -> Result<R, OsError> + Sync,
    {
        let base_est = config
            .topology
            .as_ref()
            .map_or(MAX_SHARDS as u16, TopologyMap::num_shards);
        let n_est = base_est.min(config.num_shards.max(1));
        let coord_bytes = SmpMesh::<M>::estimate_arena_bytes(n_est, config.smp_ring_capacity)
            .saturating_add(512 * 1024)
            .max(2 * 1024 * 1024);
        let mut maps = ShardedMaps::new_numa_local(coord_bytes, &config)?;
        let num_shards = maps.topology.num_shards().clamp(1, MAX_SHARDS as u16);
        let n = num_shards as usize;
        let mut out_vec = FixedVec::<R>::new_in(out_arena, n)?;

        {
            let mut coord_arena = maps.coord_map.arena();
            Self::run_with_maps_inner(
                &maps.topology,
                &mut coord_arena,
                &mut maps.shard_maps,
                &mut maps.worker_stacks,
                &mut out_vec,
                clock,
                &config,
                shard_fn,
            )?;
        }

        Ok(out_vec.into_slice())
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    fn run_with_maps_inner<'s, M, R, F>(
        topology: &TopologyMap,
        coord_arena: &mut Arena<'s>,
        shard_maps: &'s mut [Option<MemoryMap>; MAX_SHARDS],
        worker_stacks: &mut [Option<ThreadStack>; MAX_SHARDS],
        out_vec: &mut FixedVec<'_, R>,
        clock: OsClock,
        config: &ShardedConfig,
        shard_fn: F,
    ) -> Result<(), ShardedError>
    where
        M: Send + 's,
        R: Send + 's,
        F: Fn(&mut ShardRuntime<'s, M>) -> Result<R, OsError> + Sync,
    {
        let num_shards = topology.num_shards().clamp(1, MAX_SHARDS as u16);
        let n = num_shards as usize;

        coord_arena.section("runtime.mesh");
        let topology_ref = coord_arena.alloc_val(*topology)?;
        let mesh_val = SmpMesh::new_in(coord_arena, num_shards, config.smp_ring_capacity)?;
        let mesh_ref = coord_arena.alloc_val(mesh_val)?;

        // Extract `N` disjoint shard `Arena<'s>` slices from `shard_maps[0..n]`.
        let mut shard_arenas: [Option<Arena<'s>>; MAX_SHARDS] = [const { None }; MAX_SHARDS];
        for (idx, map_opt) in shard_maps.iter_mut().take(n).enumerate() {
            let m = map_opt
                .as_mut()
                .ok_or_else(|| ShardedError::Topology(OsError::invalid_input()))?;
            if let Some(dst) = shard_arenas.get_mut(idx) {
                *dst = Some(m.arena());
            }
        }

        let _restore_guard = platform::enter_caller_runtime_guard(&config.platform, true)
            .map_err(ShardedError::Topology)?;

        let party_count = u32::from(num_shards);
        let shared = SharedLaunchState {
            topology: topology_ref,
            mesh: mesh_ref,
            clock,
            config: *config,
            ready_barrier: WaitBarrier::new(party_count),
            done_barrier: WaitBarrier::new(party_count),
            teardown_barrier: WaitBarrier::new(party_count),
            has_init_err: AtomicBool::new(false),
            finished_count: AtomicU32::new(0),
        };

        let shard_fn_ref = &shard_fn;
        let shared_ref = &shared;

        thread_scope(|s| -> Result<(), ShardedError> {
            let mut handles: [Option<crate::thread::ScopeJoinHandle<'_, ShardOutcome<R>>>;
                MAX_SHARDS] = [const { None }; MAX_SHARDS];

            for (w_idx, stack_opt) in worker_stacks
                .iter_mut()
                .take(n.saturating_sub(1))
                .enumerate()
            {
                let Some(stack_ref) = stack_opt.as_mut() else {
                    shared_ref.has_init_err.store(true, Ordering::Release);
                    let unspawned = party_count.saturating_sub(w_idx as u32);
                    shared_ref.ready_barrier.arrive_aborted(unspawned);
                    return Err(ShardedError::Topology(OsError::invalid_input()));
                };

                let Some(worker_arena) = shard_arenas.get_mut(w_idx + 1).and_then(Option::take)
                else {
                    shared_ref.has_init_err.store(true, Ordering::Release);
                    let unspawned = party_count.saturating_sub(w_idx as u32);
                    shared_ref.ready_barrier.arrive_aborted(unspawned);
                    return Err(ShardedError::Topology(OsError::invalid_input()));
                };

                let sid = ShardId::new((w_idx + 1) as u16);
                let default_core = SINGLE_SHARD_TOPOLOGY.core_for_shard(ShardId::ZERO).copied();
                let Some(core) = topology_ref.core_for_shard(sid).copied().or(default_core) else {
                    shared_ref.has_init_err.store(true, Ordering::Release);
                    let unspawned = party_count.saturating_sub(w_idx as u32);
                    shared_ref.ready_barrier.arrive_aborted(unspawned);
                    return Err(ShardedError::Topology(OsError::invalid_input()));
                };

                let tcfg = platform::shard_thread_config(&config.platform, &core);

                match s.spawn(stack_ref, tcfg, move || {
                    run_one_shard(sid, worker_arena, shared_ref, shard_fn_ref)
                }) {
                    Ok(h) => {
                        if let Some(dst) = handles.get_mut(w_idx) {
                            *dst = Some(h);
                        }
                    }
                    Err((terr, _)) => {
                        shared_ref.has_init_err.store(true, Ordering::Release);
                        let unspawned = party_count.saturating_sub(w_idx as u32);
                        shared_ref.ready_barrier.arrive_aborted(unspawned);
                        return Err(ShardedError::Thread(terr));
                    }
                }
            }

            let res0 = shard_arenas.first_mut().and_then(Option::take).map_or_else(
                || {
                    shared_ref.has_init_err.store(true, Ordering::Release);
                    let _ = shared_ref.ready_barrier.wait();
                    ShardOutcome::InitErr(ShardedError::Topology(OsError::invalid_input()))
                },
                |arena0| run_one_shard(ShardId::ZERO, arena0, shared_ref, shard_fn_ref),
            );

            let mut init_err: Option<ShardedError> = None;
            let mut work_err: Option<ShardedError> = None;

            match res0 {
                ShardOutcome::Ok(val) => {
                    let _ = out_vec.try_push(val);
                }
                ShardOutcome::InitErr(e) => init_err = Some(e),
                ShardOutcome::InitAborted => {}
                ShardOutcome::WorkErr(e) => work_err = Some(e),
            }

            for h in handles.into_iter().flatten() {
                match h.join() {
                    Ok(ShardOutcome::Ok(val)) => {
                        if init_err.is_none() && work_err.is_none() {
                            let _ = out_vec.try_push(val);
                        }
                    }
                    Ok(ShardOutcome::InitErr(e)) => {
                        if init_err.is_none() {
                            init_err = Some(e);
                        }
                    }
                    Ok(ShardOutcome::InitAborted) => {}
                    Ok(ShardOutcome::WorkErr(e)) => {
                        if work_err.is_none() {
                            work_err = Some(e);
                        }
                    }
                    Err(e) => {
                        if init_err.is_none() {
                            init_err = Some(ShardedError::Thread(e));
                        }
                    }
                }
            }

            if let Some(e) = init_err {
                return Err(e);
            }

            if let Some(e) = work_err {
                return Err(e);
            }

            Ok(())
        })
    }
}

#[allow(clippy::too_many_lines)]
fn run_one_shard<'s, M, R, F>(
    sid: ShardId,
    arena: Arena<'s>,
    shared: &SharedLaunchState<'s, M>,
    shard_fn: &F,
) -> ShardOutcome<R>
where
    M: Send + 's,
    R: Send + 's,
    F: Fn(&mut ShardRuntime<'s, M>) -> Result<R, OsError> + Sync,
{
    let Some(&core_info) = shared.topology.core_for_shard(sid) else {
        shared.has_init_err.store(true, Ordering::Release);
        let _ = shared.ready_barrier.wait();
        return ShardOutcome::InitErr(ShardedError::Topology(OsError::invalid_input()));
    };

    if let Err(err) = platform::apply_shard_affinity(&shared.config.platform, &core_info) {
        shared.has_init_err.store(true, Ordering::Release);
        let _ = shared.ready_barrier.wait();
        return ShardOutcome::InitErr(ShardedError::Topology(err));
    }

    let mut arena = arena.tagged("shard");
    let mut rcfg = shared.config.reactor;
    rcfg.shard.shard_id = sid;
    rcfg.shard.seed = derive_shard_seed(rcfg.shard.seed, sid);

    let mut reactor = match OsReactor::new_in(&mut arena, shared.clock, rcfg) {
        Ok(r) => r,
        Err(rerr) => {
            shared.has_init_err.store(true, Ordering::Release);
            let _ = shared.ready_barrier.wait();
            return ShardOutcome::InitErr(ShardedError::Reactor {
                shard: sid,
                err: rerr,
            });
        }
    };

    reactor.executor().set_topology(shared.topology);

    let mut io_pool_ref = None;
    let mut buf_reg_mode = BufRegMode::None;
    let mut local_init_err: Option<ShardedError> = None;

    if !shared.has_init_err.load(Ordering::Acquire)
        && let Some(pcfg) = shared.config.io_pool
    {
        arena.section("runtime.io_pool");
        match IoPool::new_in(&mut arena, pcfg) {
            Ok(pool_val) => match arena.alloc_val(pool_val) {
                Ok(pref) => match reactor.register_io_pool(pref) {
                    Ok(mode) => {
                        buf_reg_mode = mode;
                        io_pool_ref = Some(&*pref);
                    }
                    Err(err) => {
                        local_init_err = Some(ShardedError::Topology(err));
                        shared.has_init_err.store(true, Ordering::Release);
                    }
                },
                Err(aerr) => {
                    local_init_err = Some(ShardedError::IoPool {
                        shard: sid,
                        err: IoPoolError::Alloc(aerr),
                    });

                    shared.has_init_err.store(true, Ordering::Release);
                }
            },
            Err(perr) => {
                local_init_err = Some(ShardedError::IoPool {
                    shard: sid,
                    err: perr,
                });

                shared.has_init_err.store(true, Ordering::Release);
            }
        }
    }

    let Some(ep) = shared.mesh.claim_endpoint(sid) else {
        shared.has_init_err.store(true, Ordering::Release);
        let _ = shared.ready_barrier.wait();
        return ShardOutcome::InitErr(ShardedError::MeshAlloc(AllocError::OutOfMemory));
    };

    arena.section("runtime.smp");
    let endpoint_ref = match arena.alloc_val(ep) {
        Ok(ep_ref) => &*ep_ref,
        Err(aerr) => {
            shared.has_init_err.store(true, Ordering::Release);
            let _ = shared.ready_barrier.wait();
            return ShardOutcome::InitErr(ShardedError::MeshAlloc(aerr));
        }
    };

    platform::bind_reactor_smp_wakeup(endpoint_ref, &reactor);
    reactor.bind_smp(endpoint_ref);

    let _ = shared.ready_barrier.wait();
    if shared.has_init_err.load(Ordering::Acquire) {
        shared.mesh.disable_all_kernel_wakeups();
        platform::unbind_reactor_smp_wakeup(endpoint_ref);
        reactor.unbind_smp();
        return local_init_err.map_or(ShardOutcome::InitAborted, ShardOutcome::InitErr);
    }

    let mut rt = ShardRuntime {
        shard_id: sid,
        core_info,
        topology: shared.topology,
        endpoint: endpoint_ref,
        reactor,
        io_pool: io_pool_ref,
        buf_reg_mode,
        arena,
    };

    rt.arena.section("app");
    let outcome = match shard_fn(&mut rt) {
        Ok(val) => ShardOutcome::Ok(val),
        Err(err) => {
            shared.mesh.request_shutdown();
            ShardOutcome::WorkErr(ShardedError::Workload { shard: sid, err })
        }
    };

    let prev_fin = shared.finished_count.fetch_add(1, Ordering::AcqRel);
    if prev_fin.wrapping_add(1) == u32::from(shared.topology.num_shards()) {
        shared.mesh.request_shutdown();
    }

    // Two-Phase Shutdown Rendezvous:
    let _ = shared.done_barrier.wait();

    shared.mesh.disable_all_kernel_wakeups();
    platform::unbind_reactor_smp_wakeup(rt.endpoint);
    platform::detach_shared_tcp_listeners(&mut rt.reactor);
    rt.reactor.unbind_smp();

    let _ = shared.teardown_barrier.wait();

    // All peers have cleared wakeup & shared listener handles across `teardown_barrier`;
    // dropping `rt` synchronously drains & closes this shard's `OsReactor`.
    drop(rt);
    outcome
}

#[inline]
fn derive_shard_seed(base: Seed, sid: ShardId) -> Seed {
    let mut bytes = *base.as_bytes();
    let s = sid.as_u16().to_le_bytes();
    if let Some(b0) = bytes.get_mut(0) {
        *b0 ^= s[0];
    }

    if let Some(b1) = bytes.get_mut(1) {
        *b1 ^= s[1];
    }

    if let Some(b31) = bytes.get_mut(31) {
        *b31 = b31.wrapping_add(s[0].wrapping_mul(0x9E));
    }

    Seed::from_bytes(bytes)
}
