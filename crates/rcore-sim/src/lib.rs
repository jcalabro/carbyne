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
pub mod explore;
pub mod fault;
#[cfg(feature = "workloads")]
pub mod flagship;
pub mod ipc;
pub mod net;
#[cfg(feature = "workloads")]
pub mod net_swarm;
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
    SimStorageConfig, decode_statx_buffer,
};
#[cfg(feature = "workloads")]
pub use storage_swarm::run_m7_storage_seed;
pub use swarm::{
    SingleSeedRun, SwarmCampaignConfig, SwarmFailure, SwarmProgress, SwarmProgressReporter,
    SwarmRunner, SwarmSummary, map_sim_memory,
};
pub use wheel::{EventToken, EventWheel};
