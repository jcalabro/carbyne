#![forbid(unsafe_code)]

use core::cell::Cell;
use core::fmt::Write as _;

use carbyne_alloc::{Align, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_cli::{
    ArgParser, CliError, CliItem, FlagSpec, format_help, parse_seed as cli_parse_seed,
    parse_seed_256_hex as cli_parse_seed_256_hex, parse_u16, parse_u32, parse_u64,
};
use carbyne_io::{IoPool, ShardId};
use carbyne_net::SocketAddr;
use carbyne_path::{FileMode, OpenFlags, OpenHow, ResolveFlags};
use carbyne_rand::Seed;
use carbyne_runtime::ShardCtx;
use carbyne_sys::ProcessArgs;
use carbyne_time::{Clock, Deadline, Duration, OsClock};

use super::cluster::{RunOutcome, SimConfig, SimEngine};
use super::explore::ScheduleExplorer;
use super::fault::{FaultFilter, SwarmProfile};
#[cfg(feature = "workloads")]
use super::flagship::run_flagship_seed;
#[cfg(feature = "workloads")]
use super::net_swarm::run_m6_net_seed;
use super::smp::SimSmp;
#[cfg(feature = "workloads")]
use super::storage_swarm::run_m7_storage_seed;
use super::swarm::{
    SingleSeedRun, SwarmCampaignConfig, SwarmFailure, SwarmProgress, SwarmProgressReporter,
    SwarmRunner, map_sim_memory,
};

/// Workload mode selectable via `carbyne_sim --mode <cluster|canary|explore|bench>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimCliMode {
    Run,
    Canary,
    Explore,
    Bench,
    MemLedger,
    Help,
}

/// Selected simulation workload for `carbyne_sim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SimWorkload {
    #[default]
    Default,

    Flagship,
    NetM6,
    StorageM7,
}

/// Zero-allocation parsed options for the deterministic simulator CLI (`carbyne_sim`).
#[derive(Debug, Clone, Copy)]
pub struct SimCliOptions {
    pub mode: SimCliMode,
    pub workload: SimWorkload,
    pub seed: Seed,
    pub seed_u64: u64,
    pub seed_count: u32,
    pub nodes: u16,
    pub shards: u16,
    pub chaos_ms: u64,
    pub canary_every: u32,
    pub stats_interval: Duration,
    pub threads: u16,
    pub quiet: bool,
}

impl Default for SimCliOptions {
    fn default() -> Self {
        Self {
            mode: SimCliMode::Run,
            workload: SimWorkload::Default,
            seed: Seed::from_u64(0x51A0_2026_0000_0001),
            seed_u64: 0x51A0_2026_0000_0001,
            seed_count: 1,
            nodes: 3,
            shards: 2,
            chaos_ms: 50,
            canary_every: 0,
            stats_interval: Duration::ZERO,
            threads: 1,
            quiet: false,
        }
    }
}

/// CLI argument parse error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliParseError {
    MissingValue,
    InvalidNumber,
    UnknownFlag,
}

const FLAG_SEED: u16 = 1;
const FLAG_SEEDS: u16 = 2;
const FLAG_NODES: u16 = 3;
const FLAG_SHARDS: u16 = 4;
const FLAG_CHAOS_MS: u16 = 5;
const FLAG_THREADS: u16 = 6;
const FLAG_CANARY: u16 = 7;
const FLAG_EXPLORE: u16 = 8;
const FLAG_BENCH: u16 = 9;
const FLAG_QUIET: u16 = 10;
const FLAG_HELP: u16 = 11;
const FLAG_FLAGSHIP: u16 = 12;
const FLAG_CANARY_EVERY: u16 = 13;
const FLAG_MEM_LEDGER: u16 = 18;
const FLAG_STATS_EVERY: u16 = 14;
const FLAG_NET: u16 = 15;
const FLAG_STORAGE: u16 = 16;

/// Static [`FlagSpec`] table for `carbyne_sim`, dogfooding `carbyne::cli`.
pub const SIM_CLI_SPECS: &[FlagSpec] = &[
    FlagSpec::option(
        FLAG_SEED,
        Some(b's'),
        "seed",
        "HEX|DEC",
        "Deterministic root seed (default: 0x51a0202600000001)",
    ),
    FlagSpec::option(
        FLAG_SEEDS,
        Some(b'n'),
        "seeds",
        "COUNT",
        "Number of Swarm seeds to execute (default: 1)",
    ),
    FlagSpec::option(
        FLAG_NODES,
        None,
        "nodes",
        "M",
        "Virtual nodes in cluster (1..16, default: 3)",
    ),
    FlagSpec::option(
        FLAG_SHARDS,
        None,
        "shards",
        "K",
        "Virtual shards per node (1..16, default: 2)",
    ),
    FlagSpec::option(
        FLAG_CHAOS_MS,
        None,
        "chaos-ms",
        "MS",
        "Chaos phase duration in virtual ms (default: 50)",
    ),
    FlagSpec::option(
        FLAG_THREADS,
        Some(b'j'),
        "threads",
        "T",
        "Parallel worker threads for Swarm campaigns (default: 1)",
    ),
    FlagSpec::switch(
        FLAG_FLAGSHIP,
        Some(b'f'),
        "flagship",
        "Run Milestone 8.2 Flagship Replicated WAL + Sharded Wire/HTTP RPC workload",
    ),
    FlagSpec::option(
        FLAG_CANARY_EVERY,
        None,
        "canary-every",
        "N",
        "Run Dual-Arena ASLR Canary every Nth seed (0 = disabled)",
    ),
    FlagSpec::switch(
        FLAG_CANARY,
        None,
        "canary",
        "Run Dual-Arena ASLR Determinism Canary on every seed",
    ),
    FlagSpec::option(
        FLAG_STATS_EVERY,
        None,
        "stats-every",
        "SEC",
        "Print live stats summary every N seconds, e.g. 1, 5, 500ms (0 = disabled)",
    ),
    FlagSpec::switch(
        FLAG_NET,
        None,
        "net",
        "Run M6 networking Swarm workload (IpPrefixTrie + DNS + PQ TLS 1.3 + HTTP/2 batch)",
    ),
    FlagSpec::switch(
        FLAG_STORAGE,
        None,
        "storage",
        "Run M7 crash-safe storage Swarm workload (RecordLog + CheckpointStore + compaction)",
    ),
    FlagSpec::switch(
        FLAG_EXPLORE,
        None,
        "explore",
        "Run exhaustive bounded DFS schedule explorer",
    ),
    FlagSpec::switch(
        FLAG_BENCH,
        None,
        "bench",
        "Run 6-Level EventWheel throughput benchmark (Mev/s)",
    ),
    FlagSpec::switch(
        FLAG_QUIET,
        Some(b'q'),
        "quiet",
        "Suppress summary banner on success",
    ),
    FlagSpec::switch(
        FLAG_MEM_LEDGER,
        None,
        "mem-ledger",
        "Run each flagship seed in a fresh map and print its memory ledger as JSON Lines",
    ),
    FlagSpec::switch(FLAG_HELP, Some(b'h'), "help", "Print this help message"),
];

impl SimCliOptions {
    /// Parses `ProcessArgs` (`--seed 0x...`, `--seeds N`, `--nodes M`, `--shards K`,
    /// `--chaos-ms T`, `--threads J`, `--canary`, `--explore`, `--bench`, `--quiet`, `--help`)
    /// with zero allocations via [`carbyne_cli::ArgParser`].
    pub fn parse(args: ProcessArgs) -> Result<Self, CliParseError> {
        let mut parser = ArgParser::from_process_args(args, SIM_CLI_SPECS);
        Self::parse_with_parser(&mut parser)
    }

    /// Parses a raw byte-string `argv` slice (including `argv[0]`) with zero allocations.
    pub fn parse_slice(argv: &[&[u8]]) -> Result<Self, CliParseError> {
        let mut parser = ArgParser::from_slice(argv, SIM_CLI_SPECS);
        Self::parse_with_parser(&mut parser)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_with_parser<'a, I>(parser: &mut ArgParser<'_, 'a, I>) -> Result<Self, CliParseError>
    where
        I: Iterator<Item = &'a [u8]>,
    {
        let mut opts = Self::default();

        while let Some(step) = parser.next_item() {
            let item = step.map_err(|err| match err {
                CliError::MissingValue { .. } => CliParseError::MissingValue,
                CliError::InvalidValue { .. } => CliParseError::InvalidNumber,
                CliError::UnknownLongFlag(_)
                | CliError::UnknownShortFlag(_)
                | CliError::UnexpectedValue { .. }
                | CliError::UnexpectedPositional(_) => CliParseError::UnknownFlag,
            })?;

            match item {
                CliItem::Flag { id: FLAG_HELP, .. } => {
                    opts.mode = SimCliMode::Help;
                    return Ok(opts);
                }
                CliItem::Flag {
                    id: FLAG_SEED,
                    value: Some(val),
                } => {
                    let (seed, head) = cli_parse_seed(val).ok_or(CliParseError::InvalidNumber)?;
                    opts.seed = seed;
                    opts.seed_u64 = head;
                }
                CliItem::Flag {
                    id: FLAG_SEEDS,
                    value: Some(val),
                } => {
                    opts.seed_count = parse_u32(val).ok_or(CliParseError::InvalidNumber)?.max(1);
                }
                CliItem::Flag {
                    id: FLAG_NODES,
                    value: Some(val),
                } => {
                    opts.nodes = parse_u16(val)
                        .ok_or(CliParseError::InvalidNumber)?
                        .clamp(1, 16);
                }
                CliItem::Flag {
                    id: FLAG_SHARDS,
                    value: Some(val),
                } => {
                    opts.shards = parse_u16(val)
                        .ok_or(CliParseError::InvalidNumber)?
                        .clamp(1, 16);
                }
                CliItem::Flag {
                    id: FLAG_CHAOS_MS,
                    value: Some(val),
                } => {
                    opts.chaos_ms = parse_u64(val).ok_or(CliParseError::InvalidNumber)?;
                }
                CliItem::Flag {
                    id: FLAG_THREADS,
                    value: Some(val),
                } => {
                    opts.threads = parse_u16(val)
                        .ok_or(CliParseError::InvalidNumber)?
                        .clamp(1, 64);
                }
                CliItem::Flag {
                    id: FLAG_FLAGSHIP, ..
                } => {
                    opts.workload = SimWorkload::Flagship;
                }
                CliItem::Flag { id: FLAG_NET, .. } => {
                    opts.workload = SimWorkload::NetM6;
                }
                CliItem::Flag {
                    id: FLAG_STORAGE, ..
                } => {
                    opts.workload = SimWorkload::StorageM7;
                }
                CliItem::Flag {
                    id: FLAG_CANARY_EVERY,
                    value: Some(val),
                } => {
                    opts.canary_every = parse_u32(val).ok_or(CliParseError::InvalidNumber)?;
                }
                CliItem::Flag {
                    id: FLAG_CANARY, ..
                } => {
                    opts.mode = SimCliMode::Canary;
                    opts.canary_every = 1;
                }
                CliItem::Flag {
                    id: FLAG_STATS_EVERY,
                    value: Some(val),
                } => {
                    opts.stats_interval =
                        parse_stats_interval(val).ok_or(CliParseError::InvalidNumber)?;
                }
                CliItem::Flag {
                    id: FLAG_EXPLORE, ..
                } => {
                    opts.mode = SimCliMode::Explore;
                }
                CliItem::Flag { id: FLAG_BENCH, .. } => {
                    opts.mode = SimCliMode::Bench;
                }
                CliItem::Flag {
                    id: FLAG_MEM_LEDGER,
                    ..
                } => {
                    opts.mode = SimCliMode::MemLedger;
                }
                CliItem::Flag { id: FLAG_QUIET, .. } => {
                    opts.quiet = true;
                }
                CliItem::Flag { .. } | CliItem::Positional(_) => {
                    return Err(CliParseError::UnknownFlag);
                }
            }
        }

        Ok(opts)
    }
}

#[must_use]
#[inline]
pub fn parse_seed_256_hex(bytes: &[u8]) -> Option<(Seed, u64)> {
    cli_parse_seed_256_hex(bytes)
}

fn format_seed_cli_arg(seed: Seed, out: &mut ByteBuf<'_>) {
    const fn nibble_hex(n: u8) -> u8 {
        if n < 10 { b'0' + n } else { b'a' + (n - 10) }
    }

    let _ = out.put_slice(b"0x");
    for &b in seed.as_bytes() {
        let _ = out.put_u8(nibble_hex(b >> 4));
        let _ = out.put_u8(nibble_hex(b & 0x0f));
    }
}

#[must_use]
#[inline]
pub fn parse_u64_dec_or_hex(bytes: &[u8]) -> Option<u64> {
    parse_u64(bytes)
}

/// Parses `--stats-every <SEC>` where plain integers denote seconds (`1`, `5`, `0`) and explicit
/// `s` / `ms` suffixes (`2s`, `500ms`) select seconds or milliseconds.
#[must_use]
pub fn parse_stats_interval(bytes: &[u8]) -> Option<Duration> {
    if let Some(ms_raw) = bytes.strip_suffix(b"ms") {
        let ms = parse_u64(ms_raw)?;
        Duration::from_millis(ms)
    } else if let Some(s_raw) = bytes.strip_suffix(b"s") {
        let secs = parse_u64(s_raw)?;
        Duration::from_secs(secs)
    } else {
        let secs = parse_u64(bytes)?;
        Duration::from_secs(secs)
    }
}

/// Formats a single-line human-readable periodic progress summary into `out` with zero allocations.
pub fn format_progress_line(prog: &SwarmProgress, out: &mut ByteBuf<'_>) {
    let elapsed_ms = prog.elapsed.as_millis();
    let secs_whole = elapsed_ms / 1_000;
    let secs_tenths = (elapsed_ms % 1_000) / 100;

    let pct_x10 = if prog.seed_count > 0 {
        (u64::from(prog.seeds_completed) * 1_000) / u64::from(prog.seed_count)
    } else {
        0
    };

    let span_nanos = u128::from(prog.elapsed.as_nanos().max(1));
    let seeds_per_sec = (u128::from(prog.seeds_completed) * 1_000_000_000) / span_nanos;
    let mev_x100 = (u128::from(prog.total_events) * 100_000) / span_nanos;

    let _ = writeln!(
        out,
        "carbyne_sim [{secs_whole:>4}.{secs_tenths}s] seeds={}/{} ({}.{}%) rate={seeds_per_sec}/s | ops={} events={} ({}.{:02} Mev/s) faults={} (disk={} net={} crashes={}) canaries={}",
        prog.seeds_completed,
        prog.seed_count,
        pct_x10 / 10,
        pct_x10 % 10,
        prog.committed_ops,
        prog.total_events,
        mev_x100 / 100,
        mev_x100 % 100,
        prog.total_faults,
        prog.storage_faults,
        prog.net_faults,
        prog.node_crashes,
        prog.canaries_verified,
    );
}

fn write_sim_help(stream: fn(&[u8]) -> Result<(), carbyne_sys::OsError>) {
    let mut help_mem = [core::mem::MaybeUninit::uninit(); 2048];
    let mut help_buf = ByteBuf::from_uninit_slice(&mut help_mem);
    let _ = format_help(
        b"carbyne_sim",
        "Deterministic Multi-Node x Multi-Shard Simulation Driver",
        "[OPTIONS]",
        SIM_CLI_SPECS,
        &mut help_buf,
    );

    let _ = stream(help_buf.as_bytes());
}

/// Reference multi-node × multi-shard distributed WAL + TCP RPC + SPSC workload driven by `carbyne_sim`.
#[allow(clippy::too_many_lines)]
pub fn run_reference_cluster_seed(
    arena: &mut Arena<'_>,
    seed: Seed,
    profile: SwarmProfile,
    filter: Option<FaultFilter<'_>>,
    nodes: u16,
    shards: u16,
    chaos_ms: u64,
) -> Result<SingleSeedRun, SwarmFailure> {
    let mut cfg = SimConfig::new(seed, nodes, shards);
    cfg.profile = profile;
    let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
    sim.set_fault_filter(filter);
    let smp_val = SimSmp::new_in(arena, nodes, shards, 32).map_err(SwarmFailure::Alloc)?;
    let smp: &SimSmp<'_, u64> = arena.alloc_val(smp_val).map_err(SwarmFailure::Alloc)?;

    let committed_flag = arena
        .alloc_val(Cell::new(false))
        .map_err(SwarmFailure::Alloc)?;
    let comm_ref: &_ = committed_flag;

    // Bind TCP RPC listener on Node 0 Shard 0 and persist durable WAL blocks with CRC/FNV frames.
    let Ok((listener, srv_addr)) = sim.bind_tcp_listener(0, 9000) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 1 });
    };

    let Ok(root_dir_0) = sim.open_node_root_dir(0) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 2 });
    };

    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(
            0,
            ShardId::new(0),
            run_server_shard0(ctx0, pool0, listener, root_dir_0, smp, shards, comm_ref),
        );
    }

    if shards > 1
        && let Some((ctx0_s1, _)) = sim.shard_handles(0, ShardId::new(1))
    {
        let _ = sim.spawn_on(0, ShardId::new(1), run_worker_shard1(ctx0_s1, smp));
    }

    let client_node = u16::from(nodes > 1);
    if let Ok(cli_sock) = sim.open_tcp_socket(client_node)
        && let Some((cli_ctx, cli_pool)) = sim.shard_handles(client_node, ShardId::new(0))
    {
        let _ = sim.spawn_on(
            client_node,
            ShardId::new(0),
            run_client_workload(cli_ctx, cli_pool, cli_sock, srv_addr),
        );
    }

    // Phase 1: Chaos execution.
    let phase1_limit = carbyne_time::Instant::from_nanos(chaos_ms.max(5).saturating_mul(1_000_000));
    let out1 = sim.run_with_smp_until(smp, phase1_limit, 100_000);
    if let RunOutcome::Deadlocked(rep) = out1 {
        return Err(SwarmFailure::Deadlocked {
            seed,
            stalled_tasks: rep.stalled_tasks,
        });
    }

    // Phase 2: Heal & Converge (if Chaos faulted the initial attempt, run a clean healed round!).
    sim.heal_network();
    let heal_end = sim
        .now()
        .saturating_add(Duration::from_millis_saturating(500));
    let out2 = sim.run_with_smp_until(smp, heal_end, 200_000);

    if let RunOutcome::Deadlocked(rep) = out2 {
        return Err(SwarmFailure::Deadlocked {
            seed,
            stalled_tasks: rep.stalled_tasks,
        });
    }

    if sim.total_active_tasks() != 0 {
        return Err(SwarmFailure::LivenessFailure { seed, code: 3 });
    }

    if !committed_flag.get() {
        let Ok((listener2, srv_addr2)) = sim.bind_tcp_listener(0, 9001) else {
            return Err(SwarmFailure::LivenessFailure { seed, code: 4 });
        };

        let Ok(root_dir_2) = sim.open_node_root_dir(0) else {
            return Err(SwarmFailure::LivenessFailure { seed, code: 5 });
        };

        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
            let _ = sim.spawn_on(
                0,
                ShardId::new(0),
                run_server_shard0(ctx0, pool0, listener2, root_dir_2, smp, shards, comm_ref),
            );
        }

        if shards > 1
            && let Some((ctx0_s1, _)) = sim.shard_handles(0, ShardId::new(1))
        {
            let _ = sim.spawn_on(0, ShardId::new(1), run_worker_shard1(ctx0_s1, smp));
        }

        if let Ok(cli_sock2) = sim.open_tcp_socket(client_node)
            && let Some((cli_ctx, cli_pool)) = sim.shard_handles(client_node, ShardId::new(0))
        {
            let _ = sim.spawn_on(
                client_node,
                ShardId::new(0),
                run_client_workload(cli_ctx, cli_pool, cli_sock2, srv_addr2),
            );
        }

        let heal_end2 = sim
            .now()
            .saturating_add(Duration::from_millis_saturating(500));
        let out3 = sim.run_with_smp_until(smp, heal_end2, 200_000);
        if let RunOutcome::Deadlocked(rep) = out3 {
            return Err(SwarmFailure::Deadlocked {
                seed,
                stalled_tasks: rep.stalled_tasks,
            });
        }

        if sim.total_active_tasks() != 0 || !committed_flag.get() {
            return Err(SwarmFailure::LivenessFailure { seed, code: 6 });
        }
    }

    if committed_flag.get() {
        sim.note_committed_ops(1);
    }

    Ok(SingleSeedRun {
        digest: sim.digest(),
        trace_digest: sim.trace_digest(),
        watermarks: sim.watermarks(),
    })
}

const WORKER_SHUTDOWN: u64 = u64::MAX;

#[allow(clippy::too_many_arguments)]
async fn run_server_shard0<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    listener: carbyne_io::TcpListenerCap,
    root_dir: carbyne_io::DirCap,
    smp: &'a SimSmp<'a, u64>,
    shards: u16,
    committed_flag: &'a Cell<bool>,
) {
    let _ = ctx.buggify("sim_cli.server_boot");
    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(250));
    let Ok(conn) = ctx.accept(&listener, dl).await else {
        if shards > 1 {
            let _ = smp.send(ctx, ShardId::new(1), WORKER_SHUTDOWN).await;
        }

        let _ = ctx.close_raw(listener.into_raw(), None).await;
        let _ = ctx.close_raw(root_dir.into_raw(), None).await;
        return;
    };

    let Some(mut buf) = pool.acquire_one() else {
        if shards > 1 {
            let _ = smp.send(ctx, ShardId::new(1), WORKER_SHUTDOWN).await;
        }

        let _ = ctx.close_raw(conn.into_raw(), None).await;
        let _ = ctx.close_raw(listener.into_raw(), None).await;
        let _ = ctx.close_raw(root_dir.into_raw(), None).await;
        return;
    };

    let mut received = [0u8; 16];
    let mut got = 0usize;
    while got < 16 {
        let (res, b) = ctx.recv_some(&conn, buf, dl).await;
        buf = b;
        match res {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let take = n.min(16 - got);
                if let (Some(dst), Some(src)) = (
                    received.get_mut(got..(got + take)),
                    buf.as_slice().get(..take),
                ) {
                    dst.copy_from_slice(src);
                    got += take;
                }
            }
        }
    }

    if got == 16 {
        if shards > 1 {
            let val = u64::from_le_bytes(received[0..8].try_into().unwrap_or([0; 8]))
                .min(WORKER_SHUTDOWN - 1);
            let _ = smp.send(ctx, ShardId::new(1), val).await;
            let echoed = smp.recv(ctx, ShardId::new(1)).await;
            received[0..8].copy_from_slice(&echoed.to_le_bytes());
        }

        // Write durable WAL entry + parent dir fsync.
        let how = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
        let (open_res, b2) = ctx
            .open_file_at(&root_dir, b"wal.log", how, None, buf, dl)
            .await;
        buf = b2;

        if let Ok(wal_file) = open_res {
            buf.clear();
            let _ = buf.put_slice(&received);
            let (w_res, b3) = ctx.write_all_at(&wal_file, 0, buf, dl).await;
            buf = b3;

            if w_res.is_ok()
                && ctx.fsync(&wal_file, false, dl).await.is_ok()
                && ctx.fsync_dir(&root_dir, dl).await.is_ok()
            {
                committed_flag.set(true);
            }

            let _ = ctx.close_raw(wal_file.into_raw(), None).await;
        }

        buf.clear();
        let _ = buf.put_slice(&received);
        let (_, b4) = ctx.send_all(&conn, buf, dl).await;
        buf = b4;
    }

    if shards > 1 {
        let _ = smp.send(ctx, ShardId::new(1), WORKER_SHUTDOWN).await;
    }

    drop(buf);
    let _ = ctx.close_raw(conn.into_raw(), None).await;
    let _ = ctx.close_raw(listener.into_raw(), None).await;
    let _ = ctx.close_raw(root_dir.into_raw(), None).await;
}

async fn run_worker_shard1<'a>(ctx: ShardCtx<'a>, smp: &'a SimSmp<'a, u64>) {
    let _ = ctx.buggify("sim_cli.worker_shard1");
    loop {
        let v = smp.recv(ctx, ShardId::new(0)).await;
        if v == WORKER_SHUTDOWN {
            break;
        }

        let _ = smp.send(ctx, ShardId::new(0), v.wrapping_add(1)).await;
    }
}

async fn run_client_workload<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    conn: carbyne_io::TcpConn,
    srv_addr: SocketAddr,
) {
    let _ = ctx.buggify("sim_cli.client_connect");
    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(250));
    if ctx.connect(&conn, srv_addr, dl).await.is_ok()
        && let Some(mut buf) = pool.acquire_one()
    {
        let req = [0x42u8; 16];
        let _ = buf.put_slice(&req);
        let (s_res, b2) = ctx.send_all(&conn, buf, dl).await;
        buf = b2;

        if s_res.is_ok() {
            let mut got = 0usize;
            while got < 16 {
                let (r_res, b3) = ctx.recv_some(&conn, buf, dl).await;
                buf = b3;
                match r_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
        }

        drop(buf);
    }

    let _ = ctx.close_raw(conn.into_raw(), None).await;
}

/// Entrypoint logic for `src/bin/carbyne_sim.rs`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn run_cli(args: ProcessArgs) -> i32 {
    let mut line_storage = [core::mem::MaybeUninit::uninit(); 512];
    let mut out = ByteBuf::from_uninit_slice(&mut line_storage);

    let opts = match SimCliOptions::parse(args) {
        Ok(o) => o,
        Err(err) => {
            let _ = writeln!(out, "carbyne_sim: invalid arguments ({err:?})");
            let _ = carbyne_sys::write_stderr_all(out.as_bytes());
            write_sim_help(carbyne_sys::write_stderr_all);
            return 2;
        }
    };

    match opts.mode {
        SimCliMode::Help => {
            write_sim_help(carbyne_sys::write_stdout_all);
            0
        }
        SimCliMode::Bench => run_wheel_bench(opts.seed, opts.quiet),
        SimCliMode::Explore => run_explore_mode(opts.quiet),
        SimCliMode::MemLedger => run_mem_ledger_mode(&opts),
        SimCliMode::Run | SimCliMode::Canary => {
            let mut camp_cfg = SwarmCampaignConfig::new(opts.seed, opts.seed_count);
            camp_cfg.arena_bytes = campaign_arena_bytes(&opts);
            camp_cfg.aslr_canary_every = if opts.mode == SimCliMode::Canary {
                1
            } else {
                opts.canary_every
            };

            camp_cfg.require_buggify_if_seen = opts.seed_count >= 4;

            let clock = OsClock::from_args(args);
            let t0 = clock.now();
            let is_flagship = opts.workload == SimWorkload::Flagship;
            let is_net_m6 = opts.workload == SimWorkload::NetM6;
            let is_storage_m7 = opts.workload == SimWorkload::StorageM7;

            if is_net_m6 {
                camp_cfg.arena_bytes = camp_cfg.arena_bytes.max(12 * 1024 * 1024);
                camp_cfg.require_buggify_if_seen = false;
            } else if is_storage_m7 {
                camp_cfg.arena_bytes = camp_cfg.arena_bytes.clamp(1024 * 1024, 2 * 1024 * 1024);
                camp_cfg.require_buggify_if_seen = false;
            }

            let emit_progress = |prog: &SwarmProgress| {
                let mut pbuf = [core::mem::MaybeUninit::uninit(); 320];
                let mut pout = ByteBuf::from_uninit_slice(&mut pbuf);
                format_progress_line(prog, &mut pout);
                let _ = carbyne_sys::write_stdout_all(pout.as_bytes());
            };

            let reporter = if !opts.quiet && !opts.stats_interval.is_zero() {
                Some(SwarmProgressReporter {
                    clock: &clock,
                    interval: opts.stats_interval,
                    on_progress: &emit_progress,
                })
            } else {
                None
            };

            let dispatch_seed = |arena: &mut Arena<'_>,
                                 s: Seed,
                                 prof: SwarmProfile,
                                 filt: Option<FaultFilter<'_>>|
             -> Result<SingleSeedRun, SwarmFailure> {
                match opts.workload {
                    SimWorkload::Default => run_reference_cluster_seed(
                        arena,
                        s,
                        prof,
                        filt,
                        opts.nodes,
                        opts.shards,
                        opts.chaos_ms,
                    ),
                    #[cfg(feature = "workloads")]
                    SimWorkload::NetM6 => run_m6_net_seed(arena, s, prof, filt),
                    #[cfg(feature = "workloads")]
                    SimWorkload::StorageM7 => run_m7_storage_seed(arena, s, prof, filt),
                    #[cfg(feature = "workloads")]
                    SimWorkload::Flagship => run_flagship_seed(
                        arena,
                        s,
                        prof,
                        filt,
                        opts.nodes,
                        opts.shards,
                        opts.chaos_ms,
                    ),
                    #[cfg(not(feature = "workloads"))]
                    SimWorkload::NetM6 | SimWorkload::StorageM7 | SimWorkload::Flagship => {
                        let _ = (arena, prof, filt);
                        Err(SwarmFailure::SafetyViolation { seed: s, code: 1 })
                    }
                }
            };

            let res = SwarmRunner::run_campaign_parallel_with_progress(
                camp_cfg,
                opts.threads,
                args.page_size(),
                dispatch_seed,
                reporter,
            );
            let elapsed_ns = clock.now().saturating_duration_since(t0).as_nanos().max(1);

            match res {
                Ok(sum) => {
                    if !opts.quiet {
                        out.clear();
                        let wl = if is_net_m6 {
                            "m6-net"
                        } else if is_storage_m7 {
                            "m7-storage"
                        } else if is_flagship {
                            "flagship"
                        } else {
                            "cluster"
                        };

                        let _ = writeln!(
                            out,
                            "carbyne_sim ok | workload={wl} seed=0x{:016x} seeds={} canaries={} ops={} events={} faults={} buggify={} elapsed_ms={} digest=0x{:016x}",
                            opts.seed_u64,
                            sum.seeds_run,
                            sum.canaries_verified,
                            sum.watermarks.committed_ops,
                            sum.watermarks.total_events,
                            sum.watermarks.total_faults(),
                            sum.watermarks.buggify_sites_fired,
                            elapsed_ns / 1_000_000,
                            sum.campaign_digest,
                        );

                        let _ = carbyne_sys::write_stdout_all(out.as_bytes());
                    }

                    0
                }
                Err(fail) => {
                    out.clear();
                    let fail_seed = match fail {
                        SwarmFailure::SafetyViolation { seed, .. }
                        | SwarmFailure::LivenessFailure { seed, .. }
                        | SwarmFailure::Deadlocked { seed, .. }
                        | SwarmFailure::AslrDeterminismLeak { seed, .. } => seed,
                        _ => opts.seed,
                    };

                    let flag_arg = if is_storage_m7 {
                        " --storage"
                    } else if is_net_m6 {
                        " --net"
                    } else if is_flagship {
                        " --flagship"
                    } else {
                        ""
                    };

                    let _ = write!(
                        out,
                        "carbyne_sim FAIL: {fail:?}\nreproduce: carbyne_sim{flag_arg} --seed "
                    );

                    format_seed_cli_arg(fail_seed, &mut out);
                    let _ = writeln!(
                        out,
                        " --nodes {} --shards {} --chaos-ms {}",
                        opts.nodes, opts.shards, opts.chaos_ms,
                    );

                    let _ = carbyne_sys::write_stderr_all(out.as_bytes());
                    1
                }
            }
        }
    }
}

fn campaign_arena_bytes(opts: &SimCliOptions) -> usize {
    (4 * 1024 * 1024usize)
        .saturating_add(
            (opts.nodes as usize)
                .saturating_mul((opts.shards as usize).max(1))
                .saturating_mul(768 * 1024),
        )
        .max(8 * 1024 * 1024)
}

/// Runs each flagship seed in its own campaign-sized map, outside the usual per-seed scratch
/// scope, so the ledger keeps the full region tree. Prints one snapshot per seed to stdout.
#[cfg(feature = "workloads")]
fn run_mem_ledger_mode(opts: &SimCliOptions) -> i32 {
    use carbyne_rand::Rng;

    let mut failed = false;
    for idx in 0..opts.seed_count {
        let seed = if idx == 0 {
            opts.seed
        } else {
            opts.seed.derive(b"sim.swarm_seed", u64::from(idx))
        };

        let mut prof_rng = Rng::from_seed(seed.derive(b"sim.swarm_profile", 0));
        let profile = SwarmProfile::from_swarm_rng(&mut prof_rng);
        let Ok(mut map) = map_sim_memory(campaign_arena_bytes(opts)) else {
            return 1;
        };

        {
            let mut arena = map.arena().tagged("seed");
            failed |= run_flagship_seed(
                &mut arena,
                seed,
                profile,
                None,
                opts.nodes,
                opts.shards,
                opts.chaos_ms,
            )
            .is_err();
        }

        let mut label_buf = [core::mem::MaybeUninit::uninit(); 24];
        let mut label = ByteBuf::from_uninit_slice(&mut label_buf);
        let _ = write!(label, "seed{idx}");
        let name = core::str::from_utf8(label.as_bytes()).unwrap_or("seed");
        map.ledger()
            .write_jsonl(name, u64::from(idx), 0, &mut |line| {
                let _ = carbyne_sys::write_stdout_all(line);
            });
    }

    if !map_sim_memory(65_536).is_ok_and(|map| map.ledger().is_enabled()) {
        let _ = carbyne_sys::write_stderr_all(
            b"carbyne_sim: --mem-ledger needs a build with --features mem-ledger\n",
        );
        return 2;
    }

    i32::from(failed)
}

#[cfg(not(feature = "workloads"))]
const fn run_mem_ledger_mode(_opts: &SimCliOptions) -> i32 {
    2
}

fn run_explore_mode(quiet: bool) -> i32 {
    let Ok(mut map) = map_sim_memory(2 * 1024 * 1024) else {
        return 1;
    };

    let Ok(mut scratch) = map.arena().carve_scratch(1024 * 1024, Align::PAGE_4K) else {
        return 1;
    };

    let res = ScheduleExplorer::explore_all(&mut scratch, 128, |_arena, cursor| {
        let a = cursor.choose(2);
        let b = cursor.choose(3);
        let c = cursor.fork_bool();

        if a < 2 && b < 3 {
            let _ = c;
            Ok(())
        } else {
            Err(())
        }
    });

    match res {
        Ok(sum) if sum.exhausted_all && sum.interleavings_explored == 12 => {
            if !quiet {
                let mut buf = [core::mem::MaybeUninit::uninit(); 256];
                let mut out = ByteBuf::from_uninit_slice(&mut buf);
                let _ = writeln!(
                    out,
                    "carbyne_sim explore ok | interleavings={} max_depth={} exhausted={}",
                    sum.interleavings_explored, sum.max_depth_reached, sum.exhausted_all
                );

                let _ = carbyne_sys::write_stdout_all(out.as_bytes());
            }

            0
        }
        _ => 1,
    }
}

fn run_wheel_bench(seed: Seed, quiet: bool) -> i32 {
    use super::wheel::EventWheel;
    use carbyne_rand::Rng;

    let Ok(mut map) = map_sim_memory(4 * 1024 * 1024) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok(mut wheel) = EventWheel::new_in(&mut arena, 8_192, 0, 0u64) else {
        return 1;
    };

    let mut rng = Rng::from_seed(seed);
    for i in 0..4_096u64 {
        let delta = 1 + (rng.next_u64() & 0xFFFF);
        let _ = wheel.push(delta, i);
    }

    let total_ops = 1_000_000u64;
    let t0 = carbyne_sys::monotonic_nanos().unwrap_or(0);
    let mut acc = 0u64;

    for i in 0..total_ops {
        if let Some((at_ns, payload)) = wheel.pop_next() {
            acc = acc.wrapping_add(payload);
            let delta = 1 + (rng.next_u64() & 0x3FFF);
            let _ = wheel.push(at_ns.wrapping_add(delta), i);
        }
    }

    let dt_ns = carbyne_sys::monotonic_nanos()
        .unwrap_or(t0)
        .saturating_sub(t0)
        .max(1);
    let mev_x100 = (total_ops * 100_000) / dt_ns;
    let _ = core::hint::black_box(acc);

    if !quiet {
        let mut buf = [core::mem::MaybeUninit::uninit(); 256];
        let mut out = ByteBuf::from_uninit_slice(&mut buf);
        let _ = writeln!(
            out,
            "carbyne_sim bench | active=4096 events={} ns_per_ev={}.{:02} rate={}.{:02} Mev/s",
            total_ops,
            dt_ns / total_ops,
            ((dt_ns * 100) / total_ops) % 100,
            mev_x100 / 100,
            mev_x100 % 100,
        );

        let _ = carbyne_sys::write_stdout_all(out.as_bytes());
    }

    0
}
