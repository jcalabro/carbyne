#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]
// Simulation tasks and futures are single-threaded (`!Send`) by construction.
#![allow(clippy::future_not_send)]

//! Deterministic multi-node × multi-shard simulation engine (`SimEngine`) and DST harness.
//!
//! Includes hostile fault models (`SimNet`, `SimStorage`, `SimNodeClock`, `SimSmp`), Swarm DST
//! runner, delta-debugging shrinker, DFS schedule explorer, and single-seed simulator CLI.

pub mod cli;
pub mod clock;
pub mod cluster;
#[cfg(feature = "explore")]
pub mod concur;
pub mod explore;
pub mod fault;
#[cfg(feature = "workloads")]
pub mod flagship;
pub mod ipc;
pub mod net;
#[cfg(feature = "workloads")]
pub mod net_swarm;
mod platform;
pub mod shrink;
pub mod smp;
pub mod storage;
#[cfg(feature = "workloads")]
pub mod storage_swarm;
pub mod swarm;
pub mod wheel;

pub use cli::{
    CliParseError, SimCliMode, SimCliOptions, SimWorkload, format_progress_line,
    parse_stats_interval, parse_u64_dec_or_hex, run_cli,
};
pub use clock::{SimClockConfig, SimNodeClock};
pub use cluster::{DeadlockReport, RunOutcome, SimConfig, SimEngine, SimEvent, WaitCycleEdge};
#[cfg(feature = "explore")]
pub use concur::{
    ConcurConfig, ConcurFailure, ConcurScope, ConcurSpawner, ConcurSummary, ConcurrencyExplorer,
    ExploreStrategy, FailureKind, MAX_CONCUR_DECISIONS, MAX_CONCUR_THREADS, MAX_CONCUR_TRACE,
    MemoryModel, TraceEvent,
};
pub use explore::{ExploreCursor, ExploreSummary, MAX_EXPLORE_DEPTH, ScheduleExplorer};
pub use fault::{
    FAULT_KIND_COUNT, FaultController, FaultFilter, FaultKind, RecordedFault, SwarmProfile,
    Watermarks,
};
pub use ipc::{IPC_HANDLE_TAG, IpcCompletion, SimIpc};
pub use net::{LinkPolicy, LinkState, NET_HANDLE_TAG, NetWireEvent, SimNet, SimNetConfig};
#[cfg(feature = "workloads")]
pub use net_swarm::{run_m6_net_seed, run_m6_tls_backpressure_seed};
pub use shrink::{FaultShrinker, MAX_SHRUNK_FAULTS, ShrinkResult};
pub use smp::{SimCrashListener, SimSmp, SmpDelivery, SmpRecvFuture, SmpSendFuture};
pub use storage::{
    MAX_DENTRIES_PER_DIR, MAX_NAME_BYTES, MAX_SECTORS_PER_FILE, SECTOR_BYTES, SimStorage,
    SimStorageConfig,
};
#[cfg(feature = "workloads")]
pub use storage_swarm::run_m7_storage_seed;
pub use swarm::{
    SingleSeedRun, SwarmCampaignConfig, SwarmFailure, SwarmProgress, SwarmProgressReporter,
    SwarmRunner, SwarmSummary, map_sim_memory,
};
pub use wheel::{EventToken, EventWheel};

/// Ergonomic [`carbyne_alloc::Arena`] extension methods for carving simulation engines, event wheels,
/// and SMP meshes.
pub trait ArenaSimExt<'a> {
    /// Carves a [`SimEngine`] for the configured cluster topology from the arena.
    fn carve_sim_engine(
        &mut self,
        cfg: SimConfig,
    ) -> Result<SimEngine<'a>, carbyne_alloc::AllocError>;

    /// Carves an [`EventWheel`] for up to `capacity` concurrent events from the arena.
    fn carve_event_wheel<E: Copy>(
        &mut self,
        capacity: u32,
        initial_ns: u64,
        sentinel: E,
    ) -> Result<EventWheel<'a, E>, carbyne_alloc::AllocError>;

    /// Carves a simulated SPSC SMP mesh from the arena.
    fn carve_sim_smp<T: 'a>(
        &mut self,
        num_nodes: u16,
        shards_per_node: u16,
        ring_capacity_per_pair: u32,
    ) -> Result<SimSmp<'a, T>, carbyne_alloc::AllocError>;
}

impl<'a> ArenaSimExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_sim_engine(
        &mut self,
        cfg: SimConfig,
    ) -> Result<SimEngine<'a>, carbyne_alloc::AllocError> {
        SimEngine::new_in(self, cfg)
    }

    #[inline]
    fn carve_event_wheel<E: Copy>(
        &mut self,
        capacity: u32,
        initial_ns: u64,
        sentinel: E,
    ) -> Result<EventWheel<'a, E>, carbyne_alloc::AllocError> {
        EventWheel::new_in(self, capacity, initial_ns, sentinel)
    }

    #[inline]
    fn carve_sim_smp<T: 'a>(
        &mut self,
        num_nodes: u16,
        shards_per_node: u16,
        ring_capacity_per_pair: u32,
    ) -> Result<SimSmp<'a, T>, carbyne_alloc::AllocError> {
        SimSmp::new_in(self, num_nodes, shards_per_node, ring_capacity_per_pair)
    }
}
