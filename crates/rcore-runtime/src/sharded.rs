//! Multi-core share-nothing Linux runtime launcher (`ShardedMaps`, `ShardedRuntime` & `ShardRuntime`).
//!
//! Spawns `1..=N` freestanding `clone3` shard threads, pins each thread via `sched_setaffinity`
//! *before* mapping and `MADV_POPULATE_WRITE`-prefaulting its NUMA-local [`MemoryMap`], wires
//! fixed `IoPool`s and the `128 B`-isolated [`SmpMesh`], and enforces a two-phase shutdown
//! rendezvous so no peer ever sends `MSG_RING` to a closed `ring_fd`.

use core::cell::UnsafeCell;
use core::fmt;
use core::future::Future;
use core::mem::{ManuallyDrop, MaybeUninit, needs_drop};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::sync::smp::{SmpEndpoint, SmpLocal, SmpMesh};
use crate::thread::{
    DEFAULT_THREAD_STACK_BYTES, ThreadConfig, ThreadError, ThreadStack, scope as thread_scope,
};
use crate::uring::BufRegMode;
use rcore_alloc::{
    Align, AllocError, Arena, GuardPolicy, HugePagePolicy, MapConfig, MapError, MemoryMap,
    PrefaultPolicy,
};
use rcore_collections::FullError;
use rcore_io::{IoPool, IoPoolConfig, IoPoolError, ShardId};
use rcore_rand::Seed;
use rcore_sys::sys::clone::{SigSet, mask_async_signals, restore_sigmask};
use rcore_sys::sys::futex::FutexBarrier;
use rcore_sys::sys::topology::{
    CoreInfo, MAX_SHARDS, SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap, get_thread_affinity,
    set_thread_affinity,
};
use rcore_sys::{Errno, ProcessArgs};
use rcore_time::OsClock;

use super::scope::TaskHandle;
use super::{RuntimeError, ShardConfig, ShardCtx, UringReactor, UringReactorConfig};

/// Errors returned when launching or running a multi-core [`ShardedRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardedError {
    /// Coordinator `Arena` ran out of space for `SmpMesh` or shard result slots.
    MeshAlloc(AllocError),
    /// Topology discovery or thread affinity syscall failed.
    Topology(Errno),
    /// Mapping a worker `ThreadStack` or NUMA-local shard `MemoryMap` failed.
    Map(MapError),
    /// Spawning or joining a `clone3` worker thread failed.
    Thread(ThreadError),
    /// Per-shard `UringReactor` initialization failed (e.g. `RuntimeError::UnsupportedKernel`).
    Reactor { shard: ShardId, err: RuntimeError },
    /// Per-shard `IoPool` allocation or registration failed.
    IoPool { shard: ShardId, err: IoPoolError },
    /// User shard workload returned `Err((shard, errno))`.
    Workload { shard: ShardId, err: Errno },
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
    /// Explicit topology override (`None` probes `/sys/devices/system/{cpu,node}` + affinity).
    pub topology: Option<TopologyMap>,
    /// Optional shard cap applied when probing hardware topology (`None` uses all physical cores).
    pub max_shards: Option<u16>,
    /// Base OS page size (`>= 4096`, e.g. `args.page_size()`).
    pub page_size: usize,
    /// Usable bytes mapped & pre-faulted per shard *after* pinning to that shard's CPU core.
    pub shard_arena_bytes: usize,
    /// Usable downward stack bytes per `clone3` worker thread (`>= 20 KiB`, surrounded by `PROT_NONE` guards).
    pub thread_stack_bytes: usize,
    /// Bounded SPSC ring capacity per `(src, dst)` shard pair in `SmpMesh` (power-of-two `>= 2`).
    pub smp_ring_capacity: u32,
    /// Template per-shard `UringReactorConfig` (`shard_id` and derived `seed` are specialized per shard).
    pub reactor: UringReactorConfig,
    /// Optional per-shard `IoPool` carved in each shard's NUMA-local `MemoryMap` and registered on its ring.
    pub io_pool: Option<IoPoolConfig>,
    /// When `true` (default), pins every shard thread via `sched_setaffinity` *before* mapping its `MemoryMap`.
    pub pin_threads: bool,
    /// When `true` (default), masks async POSIX signals across all shard threads while keeping fault signals unblocked.
    pub mask_signals: bool,
}

impl ShardedConfig {
    /// Production multi-core configuration derived from `ProcessArgs` (`16 MiB` NUMA-local arena per shard).
    #[must_use]
    pub fn for_args(args: &ProcessArgs, base_seed: Seed) -> Self {
        Self::with_page_size(args.page_size(), base_seed)
    }

    #[must_use]
    pub const fn with_page_size(page_size: usize, base_seed: Seed) -> Self {
        let shard_cfg = ShardConfig::new(ShardId::ZERO, base_seed);
        Self {
            topology: None,
            max_shards: None,
            page_size,
            shard_arena_bytes: 16 * 1024 * 1024,
            thread_stack_bytes: DEFAULT_THREAD_STACK_BYTES,
            smp_ring_capacity: 256,
            reactor: UringReactorConfig::new(shard_cfg),
            io_pool: Some(IoPoolConfig::page_4k(64, 4096)),
            pin_threads: true,
            mask_signals: true,
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_max_shards(mut self, max_shards: u16) -> Self {
        self.max_shards = Some(max_shards);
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

    #[must_use]
    #[inline]
    pub const fn with_pinning(mut self, pin: bool) -> Self {
        self.pin_threads = pin;
        self
    }
}

fn resolve_topology(config: &ShardedConfig) -> Result<TopologyMap, ShardedError> {
    config.topology.map_or_else(
        || {
            let mut tcfg = TopologyConfig::physical_cores_only();
            if let Some(cap) = config.max_shards {
                tcfg = tcfg.with_max_shards(cap);
            }
            TopologyMap::probe_with_config(tcfg).map_err(ShardedError::Topology)
        },
        |mut t| {
            if let Some(cap) = config.max_shards
                && cap < t.num_shards()
            {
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
/// allowing zero-copy [`rcore_io::ForeignIoBuf<'s>`] and [`rcore_io::ForeignLease<'s, T>`] values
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

struct NumaMapInitSync<'a> {
    topology: &'a TopologyMap,
    shard_bytes: usize,
    page_size: usize,
    pin_threads: bool,
    slots: &'a [UnsafeCell<Option<Result<MemoryMap, ShardedError>>>],
}

// SAFETY: Each thread `idx` writes exclusively to `slots[idx]` before `thread_scope` joins.
#[allow(unsafe_code)]
unsafe impl Sync for NumaMapInitSync<'_> {}

impl ShardedMaps {
    /// Discovers hardware topology, allocates `N - 1` guard-paged [`ThreadStack`]s, and maps +
    /// `MADV_POPULATE_WRITE`-prefaults every shard's [`MemoryMap`] **on its pinned physical CPU**
    /// for guaranteed first-touch NUMA locality.
    #[allow(unsafe_code, clippy::too_many_lines, clippy::cast_possible_truncation)]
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

        let saved_affinity = if config.pin_threads {
            get_thread_affinity().ok()
        } else {
            None
        };
        let _restore = CallerAffinityRestore {
            saved_affinity,
            saved_sigmask: None,
        };

        let result_slots: [UnsafeCell<Option<Result<MemoryMap, ShardedError>>>; MAX_SHARDS] =
            [const { UnsafeCell::new(None) }; MAX_SHARDS];
        let sync = NumaMapInitSync {
            topology: &topology,
            shard_bytes: config.shard_arena_bytes,
            page_size: config.page_size,
            pin_threads: config.pin_threads,
            slots: &result_slots,
        };
        let sync_ref = &sync;

        thread_scope(|s| -> Result<(), ShardedError> {
            let mut handles: [Option<crate::thread::ScopeJoinHandle<'_, ()>>; MAX_SHARDS] =
                [const { None }; MAX_SHARDS];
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
                        map_one_shard_numa(sid, sync_ref);
                    })
                    .map_err(|(e, _)| ShardedError::Thread(e))?;
                if let Some(dst) = handles.get_mut(w_idx) {
                    *dst = Some(h);
                }
            }

            map_one_shard_numa(ShardId::ZERO, sync_ref);

            for h in handles.into_iter().flatten() {
                h.join()?;
            }
            Ok(())
        })?;

        let mut shard_maps: [Option<MemoryMap>; MAX_SHARDS] = [const { None }; MAX_SHARDS];
        for (idx, cell) in result_slots.into_iter().take(n).enumerate() {
            match cell.into_inner() {
                Some(Ok(m)) => {
                    if let Some(dst) = shard_maps.get_mut(idx) {
                        *dst = Some(m);
                    }
                }
                Some(Err(e)) => return Err(e),
                None => return Err(ShardedError::Topology(Errno::EINVAL)),
            }
        }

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

    #[must_use]
    #[inline]
    pub const fn num_shards(&self) -> u16 {
        self.topology.num_shards()
    }
}

#[allow(unsafe_code)]
fn map_one_shard_numa(sid: ShardId, sync: &NumaMapInitSync<'_>) {
    let res = (|| -> Result<MemoryMap, ShardedError> {
        let core = sync
            .topology
            .core_for_shard(sid)
            .ok_or(ShardedError::Topology(Errno::EINVAL))?;
        if sync.pin_threads {
            set_thread_affinity(&core.cpuset()).map_err(ShardedError::Topology)?;
        }
        let mcfg = MapConfig {
            page_size: sync.page_size,
            min_align: Align::PAGE_4K,
            guard: GuardPolicy::Pages(1),
            huge_pages: HugePagePolicy::Transparent,
            prefault: PrefaultPolicy::PopulateWrite,
            lock_in_ram: false,
            exclude_core_dump: true,
        };
        MemoryMap::with_config(sync.shard_bytes, mcfg).map_err(ShardedError::Map)
    })();
    if let Some(slot) = sync.slots.get(sid.as_usize()) {
        // SAFETY: Disjoint index `sid` written once prior to `thread_scope` join.
        unsafe {
            ptr::write(slot.get(), Some(res));
        }
    }
}

/// Per-shard runtime environment passed by value to the workload closure on each pinned core.
///
/// `'s` is the unified lifetime of [`ShardedMaps`], shared across this shard's NUMA-local
/// [`Arena<'s>`], [`IoPool<'s>`], [`SmpMesh<'s, M>`], and [`TopologyMap`].
pub struct ShardRuntime<'s, M> {
    shard_id: ShardId,
    core_info: CoreInfo,
    topology: &'s TopologyMap,
    endpoint: &'s SmpEndpoint<'s, 's, M>,
    reactor: ManuallyDrop<UringReactor<'s>>,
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
    pub fn ctx(&self) -> ShardCtx<'s> {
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
    pub fn reactor(&self) -> &UringReactor<'s> {
        &self.reactor
    }

    #[inline]
    pub fn reactor_mut(&mut self) -> &mut UringReactor<'s> {
        &mut self.reactor
    }

    /// Spawns a shard-local task onto this shard's default `SchedGroup`.
    #[inline]
    pub fn spawn<F>(&self, fut: F) -> Result<TaskHandle<'s>, FullError<F>>
    where
        F: Future<Output = ()> + 's,
    {
        self.reactor.spawn(fut)
    }

    /// Drives this shard's 5-stage `UringReactor` + `SmpMesh` loop until all local tasks and I/O complete.
    pub fn run_until_done(&mut self) -> Result<u64, Errno> {
        self.reactor.run_until_done()
    }

    /// Drives this shard's reactor loop until [`SmpMesh::request_shutdown`] is signaled AND all
    /// local tasks, in-flight I/O, and outbound SPSC messages have drained.
    pub fn run_until_mesh_shutdown(&mut self) -> Result<u64, Errno> {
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

struct SharedLaunchState<'s, M, R> {
    topology: &'s TopologyMap,
    mesh: &'s SmpMesh<'s, M>,
    endpoints: &'s [SmpEndpoint<'s, 's, M>],
    clock: OsClock,
    config: ShardedConfig,
    ready_barrier: FutexBarrier,
    done_barrier: FutexBarrier,
    teardown_barrier: FutexBarrier,
    has_init_err: AtomicBool,
    init_err: UnsafeCell<MaybeUninit<ShardedError>>,
    has_work_err: AtomicBool,
    work_err: UnsafeCell<MaybeUninit<ShardedError>>,
    output_init_mask: AtomicU64,
    finished_count: AtomicU32,
    outputs: &'s [UnsafeCell<MaybeUninit<R>>],
}

// SAFETY: Error slots are guarded by single-winner `AtomicBool` CAS; `endpoints[sid]` and
// `outputs[sid]` are accessed exclusively by shard `sid`.
#[allow(unsafe_code)]
unsafe impl<M: Send, R: Send> Sync for SharedLaunchState<'_, M, R> {}

impl<M, R> SharedLaunchState<'_, M, R> {
    #[allow(unsafe_code)]
    fn record_init_err(&self, err: ShardedError) {
        if self
            .has_init_err
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: Single winner of `has_init_err` CAS writes `init_err` before `ready_barrier`.
            unsafe {
                ptr::write(self.init_err.get(), MaybeUninit::new(err));
            }
        }
    }

    #[allow(unsafe_code)]
    fn record_work_err(&self, err: ShardedError) {
        if self
            .has_work_err
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: Single winner of `has_work_err` CAS writes `work_err` before `done_barrier`.
            unsafe {
                ptr::write(self.work_err.get(), MaybeUninit::new(err));
            }
        }
    }
}

struct CallerAffinityRestore {
    saved_affinity: Option<rcore_sys::sys::topology::CpuSet>,
    saved_sigmask: Option<SigSet>,
}

impl Drop for CallerAffinityRestore {
    fn drop(&mut self) {
        if let Some(mask) = &self.saved_affinity {
            let _ = set_thread_affinity(mask);
        }
        if let Some(sig) = self.saved_sigmask {
            let _ = restore_sigmask(sig);
        }
    }
}

/// Multi-core hardware shard launcher (`rcore::rt::ShardedRuntime`).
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
    /// [`rcore_io::ForeignIoBuf<'s>`] or [`rcore_io::ForeignLease<'s, T>`] handles directly!
    #[allow(unsafe_code, clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub fn run_with_maps<'s, M, R, F>(
        maps: &'s mut ShardedMaps,
        clock: OsClock,
        config: &ShardedConfig,
        shard_fn: F,
    ) -> Result<&'s mut [R], ShardedError>
    where
        M: Send + 's,
        R: Send + 's,
        F: Fn(&mut ShardRuntime<'s, M>) -> Result<R, Errno> + Sync,
    {
        let num_shards = maps.topology.num_shards().clamp(1, MAX_SHARDS as u16);
        let n = num_shards as usize;

        let mut coord_arena = maps.coord_map.arena();
        let topology_ref = coord_arena.alloc_val(maps.topology)?;
        let mesh_val = SmpMesh::new_in(&mut coord_arena, num_shards, config.smp_ring_capacity)?;
        let mesh_ref = coord_arena.alloc_val(mesh_val)?;
        let endpoints_slice = coord_arena.alloc_with(n, |idx| {
            let sid = ShardId::new(idx as u16);
            mesh_ref
                .claim_endpoint(sid)
                .unwrap_or_else(|| rcore_sys::exit(137))
        })?;
        let out_cells =
            coord_arena.alloc_with(n, |_| UnsafeCell::new(MaybeUninit::<R>::uninit()))?;

        // Extract `N` disjoint shard `Arena<'s>` slices from `maps.shard_maps[0..n]`.
        let mut shard_arenas: [Option<Arena<'s>>; MAX_SHARDS] = [const { None }; MAX_SHARDS];
        for (idx, map_opt) in maps.shard_maps.iter_mut().take(n).enumerate() {
            let m = map_opt
                .as_mut()
                .ok_or(ShardedError::Topology(Errno::EINVAL))?;
            if let Some(dst) = shard_arenas.get_mut(idx) {
                *dst = Some(m.arena());
            }
        }

        let saved_affinity = if config.pin_threads {
            get_thread_affinity().ok()
        } else {
            None
        };
        let saved_sigmask = if config.mask_signals {
            Some(mask_async_signals().map_err(ShardedError::Topology)?)
        } else {
            None
        };
        let _restore_guard = CallerAffinityRestore {
            saved_affinity,
            saved_sigmask,
        };

        let party_count = u32::from(num_shards);
        let shared = SharedLaunchState {
            topology: topology_ref,
            mesh: mesh_ref,
            endpoints: endpoints_slice,
            clock,
            config: *config,
            ready_barrier: FutexBarrier::new(party_count),
            done_barrier: FutexBarrier::new(party_count),
            teardown_barrier: FutexBarrier::new(party_count),
            has_init_err: AtomicBool::new(false),
            init_err: UnsafeCell::new(MaybeUninit::uninit()),
            has_work_err: AtomicBool::new(false),
            work_err: UnsafeCell::new(MaybeUninit::uninit()),
            output_init_mask: AtomicU64::new(0),
            finished_count: AtomicU32::new(0),
            outputs: out_cells,
        };

        let shard_fn_ref = &shard_fn;
        let shared_ref = &shared;
        let worker_stacks = &mut maps.worker_stacks;

        let scope_res: Result<(), ShardedError> = thread_scope(|s| {
            let mut handles: [Option<crate::thread::ScopeJoinHandle<'_, ()>>; MAX_SHARDS] =
                [const { None }; MAX_SHARDS];

            for (w_idx, stack_opt) in worker_stacks
                .iter_mut()
                .take(n.saturating_sub(1))
                .enumerate()
            {
                let Some(stack_ref) = stack_opt.as_mut() else {
                    let unspawned = party_count.saturating_sub(w_idx as u32);
                    shared_ref.ready_barrier.arrive_aborted(unspawned);
                    return Err(ShardedError::Topology(Errno::EINVAL));
                };
                let Some(worker_arena) = shard_arenas.get_mut(w_idx + 1).and_then(Option::take)
                else {
                    let unspawned = party_count.saturating_sub(w_idx as u32);
                    shared_ref.ready_barrier.arrive_aborted(unspawned);
                    return Err(ShardedError::Topology(Errno::EINVAL));
                };
                let sid = ShardId::new((w_idx + 1) as u16);
                let default_core = SINGLE_SHARD_TOPOLOGY.core_for_shard(ShardId::ZERO).copied();
                let Some(core) = topology_ref.core_for_shard(sid).copied().or(default_core) else {
                    let unspawned = party_count.saturating_sub(w_idx as u32);
                    shared_ref.ready_barrier.arrive_aborted(unspawned);
                    return Err(ShardedError::Topology(Errno::EINVAL));
                };
                let tcfg = if config.pin_threads {
                    ThreadConfig::new().with_affinity(core.cpuset(), false)
                } else {
                    ThreadConfig::new()
                };
                match s.spawn(stack_ref, tcfg, move || {
                    run_one_shard(sid, worker_arena, shared_ref, shard_fn_ref);
                }) {
                    Ok(h) => {
                        if let Some(dst) = handles.get_mut(w_idx) {
                            *dst = Some(h);
                        }
                    }
                    Err((terr, _)) => {
                        shared_ref.record_init_err(ShardedError::Thread(terr));
                        let unspawned = party_count.saturating_sub(w_idx as u32);
                        shared_ref.ready_barrier.arrive_aborted(unspawned);
                        return Err(ShardedError::Thread(terr));
                    }
                }
            }

            if let Some(arena0) = shard_arenas.first_mut().and_then(Option::take) {
                run_one_shard(ShardId::ZERO, arena0, shared_ref, shard_fn_ref);
            }

            for h in handles.into_iter().flatten() {
                h.join()?;
            }
            Ok(())
        });
        scope_res?;

        if shared.has_init_err.load(Ordering::Acquire) {
            // SAFETY: Initialized by the winning thread before returning.
            let uninit_e = unsafe { ptr::read(shared.init_err.get()) };
            // SAFETY: Guaranteed initialized when `has_init_err == true`.
            return Err(unsafe { uninit_e.assume_init() });
        }
        if shared.has_work_err.load(Ordering::Acquire) {
            if needs_drop::<R>() {
                let mut mask = shared.output_init_mask.load(Ordering::Acquire);
                while mask != 0 {
                    let idx = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    if let Some(cell) = out_cells.get(idx) {
                        let ptr_mut = cell.get();
                        // SAFETY: `ptr_mut` points to `MaybeUninit<R>` initialized by shard `idx`.
                        let slot_mut = unsafe { &mut *ptr_mut };
                        // SAFETY: Initialized once before `done_barrier`.
                        unsafe {
                            slot_mut.assume_init_drop();
                        }
                    }
                }
            }
            // SAFETY: Initialized by the winning thread before `done_barrier`.
            let uninit_e = unsafe { ptr::read(shared.work_err.get()) };
            // SAFETY: Guaranteed initialized when `has_work_err == true`.
            return Err(unsafe { uninit_e.assume_init() });
        }

        let raw_ptr = out_cells.as_ptr().cast::<R>().cast_mut();
        // SAFETY: Every shard `0..n` wrote `Ok(R)` into `out_cells[i]` before `done_barrier`.
        let initialized_slice = unsafe { core::slice::from_raw_parts_mut(raw_ptr, n) };
        Ok(initialized_slice)
    }

    /// One-shot convenience launcher mapping NUMA-local [`ShardedMaps`] automatically, executing
    /// `shard_fn`, and copying the `N` per-shard outputs into `out_arena`.
    pub fn run<'out, M, R, F>(
        out_arena: &mut Arena<'out>,
        clock: OsClock,
        config: ShardedConfig,
        shard_fn: F,
    ) -> Result<&'out mut [R], ShardedError>
    where
        M: Send + 'static,
        R: Send + 'static,
        F: for<'s> Fn(&mut ShardRuntime<'s, M>) -> Result<R, Errno> + Sync,
    {
        #[allow(clippy::cast_possible_truncation)]
        let base_est = config
            .topology
            .as_ref()
            .map_or(MAX_SHARDS as u16, TopologyMap::num_shards);
        let n_est = config.max_shards.map_or(base_est, |m| base_est.min(m));
        let coord_bytes = SmpMesh::<M>::estimate_arena_bytes(n_est, config.smp_ring_capacity)
            .saturating_add(size_of::<R>().saturating_mul(n_est as usize))
            .saturating_add(512 * 1024)
            .max(2 * 1024 * 1024);
        let mut maps = ShardedMaps::new_numa_local(coord_bytes, &config)?;
        let res_slice = Self::run_with_maps::<M, R, _>(&mut maps, clock, &config, shard_fn)?;
        let n = res_slice.len();
        let raw_out = out_arena.alloc_uninit::<R>(n)?;
        for (dst, src) in raw_out.iter_mut().zip(res_slice.iter_mut()) {
            #[allow(unsafe_code)]
            // SAFETY: Moves each initialized `R` out of `maps.coord_map` once before `maps` drops.
            let val = unsafe { ptr::read(src) };
            let _ = dst.write(val);
        }
        #[allow(unsafe_code)]
        let ptr_r = raw_out.as_mut_ptr().cast::<R>();
        #[allow(unsafe_code)]
        // SAFETY: All `n` elements in `raw_out` were initialized above.
        Ok(unsafe { core::slice::from_raw_parts_mut(ptr_r, n) })
    }
}

#[allow(unsafe_code, clippy::too_many_lines)]
fn run_one_shard<'s, M, R, F>(
    sid: ShardId,
    mut arena: Arena<'s>,
    shared: &SharedLaunchState<'s, M, R>,
    shard_fn: &F,
) where
    M: Send + 's,
    R: Send + 's,
    F: Fn(&mut ShardRuntime<'s, M>) -> Result<R, Errno> + Sync,
{
    let Some(&core_info) = shared.topology.core_for_shard(sid) else {
        shared.record_init_err(ShardedError::Topology(Errno::EINVAL));
        let _ = shared.ready_barrier.wait();
        return;
    };

    if shared.config.pin_threads
        && let Err(err) = set_thread_affinity(&core_info.cpuset())
    {
        shared.record_init_err(ShardedError::Topology(err));
        let _ = shared.ready_barrier.wait();
        return;
    }

    let mut rcfg = shared.config.reactor;
    rcfg.shard.shard_id = sid;
    rcfg.shard.seed = derive_shard_seed(rcfg.shard.seed, sid);

    let mut reactor = match UringReactor::new_in(&mut arena, shared.clock, rcfg) {
        Ok(r) => r,
        Err(rerr) => {
            shared.record_init_err(ShardedError::Reactor {
                shard: sid,
                err: rerr,
            });
            let _ = shared.ready_barrier.wait();
            return;
        }
    };
    reactor.executor().set_topology(shared.topology);

    let mut io_pool_ref = None;
    let mut buf_reg_mode = BufRegMode::None;
    if !shared.has_init_err.load(Ordering::Acquire)
        && let Some(pcfg) = shared.config.io_pool
    {
        match IoPool::new_in(&mut arena, pcfg) {
            Ok(pool_val) => match arena.alloc_val(pool_val) {
                Ok(pref) => match reactor.register_io_pool(pref) {
                    Ok(mode) => {
                        buf_reg_mode = mode;
                        io_pool_ref = Some(&*pref);
                    }
                    Err(err) => {
                        shared.record_init_err(ShardedError::Topology(err));
                    }
                },
                Err(aerr) => {
                    shared.record_init_err(ShardedError::IoPool {
                        shard: sid,
                        err: IoPoolError::Alloc(aerr),
                    });
                }
            },
            Err(perr) => {
                shared.record_init_err(ShardedError::IoPool {
                    shard: sid,
                    err: perr,
                });
            }
        }
    }

    let Some(endpoint_ref) = shared.endpoints.get(sid.as_usize()) else {
        shared.record_init_err(ShardedError::MeshAlloc(AllocError::OutOfMemory));
        let _ = shared.ready_barrier.wait();
        return;
    };

    // SAFETY: `reactor`'s `RemoteWakeHandle` lives in `arena` (`'s`), which outlives `teardown_barrier`.
    unsafe {
        endpoint_ref.bind_uring_wakeup(reactor.raw_ring_fd(), reactor.ring().remote_wake_handle());
    }
    // SAFETY: `endpoint_ref` lives for `'s` and is unbound before `reactor` drops.
    let binding = unsafe { endpoint_ref.reactor_binding_raw() };
    reactor.bind_smp(binding);

    let _ = shared.ready_barrier.wait();
    if shared.has_init_err.load(Ordering::Acquire) {
        shared.mesh.disable_all_kernel_wakeups();
        endpoint_ref.unbind_uring_wakeup();
        reactor.unbind_smp();
        return;
    }

    let mut rt = ShardRuntime {
        shard_id: sid,
        core_info,
        topology: shared.topology,
        endpoint: endpoint_ref,
        reactor: ManuallyDrop::new(reactor),
        io_pool: io_pool_ref,
        buf_reg_mode,
        arena,
    };

    let res = shard_fn(&mut rt);
    match res {
        Ok(val) => {
            if let Some(out_cell) = shared.outputs.get(sid.as_usize()) {
                // SAFETY: Exclusive slot `outputs[sid]` written once prior to `done_barrier`.
                unsafe {
                    ptr::write(out_cell.get(), MaybeUninit::new(val));
                }
                let _ = shared
                    .output_init_mask
                    .fetch_or(1u64 << sid.as_u16(), Ordering::Release);
            }
        }
        Err(err) => {
            shared.record_work_err(ShardedError::Workload { shard: sid, err });
            shared.mesh.request_shutdown();
        }
    }

    let prev_fin = shared.finished_count.fetch_add(1, Ordering::AcqRel);
    if prev_fin.wrapping_add(1) == u32::from(shared.topology.num_shards()) {
        shared.mesh.request_shutdown();
    }

    // Two-Phase Shutdown Rendezvous:
    let _ = shared.done_barrier.wait();

    shared.mesh.disable_all_kernel_wakeups();
    rt.endpoint.unbind_uring_wakeup();
    rt.reactor.unbind_smp();

    let _ = shared.teardown_barrier.wait();

    // SAFETY: All peers have cleared `ring_fd` / `RemoteWakeHandle` across `teardown_barrier`;
    // now synchronously drain & close this shard's `UringReactor`!
    unsafe {
        ManuallyDrop::drop(&mut rt.reactor);
    }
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
