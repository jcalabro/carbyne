#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Concurrency exploration of the runtime's lock-free code (`just explore`).
//!
//! Every scenario runs the real `SmpMesh`, `WakerTable`, `IoPool`, `WaitBarrier`, metric
//! `Registry` and thread join code. An exhaustive scenario must cover every schedule under both
//! memory models; a sampled one says how many random schedules it ran.
//!
//! `CARBYNE_EXPLORE_FILTER=text` runs the scenarios whose `name/model` contains `text`.
//! `CARBYNE_EXPLORE_REPLAY=choices` replays one execution and needs a filter that names
//! exactly one scenario, as printed by a failure.

use core::fmt::{self, Write as _};
use core::mem::MaybeUninit;
use core::sync::atomic::AtomicU32 as CoreAtomicU32;

use carbyne_alloc::{Align, Arena, MemoryMap, Scratch};
use carbyne_bytes::ByteBuf;
use carbyne_io::{IoPool, IoPoolConfig, ShardId};
use carbyne_ops::{Label, Registry, RegistryConfig, TextFormat};
use carbyne_runtime::sync::smp::{SleepDecision, SmpEndpoint, SmpMesh};
use carbyne_runtime::thread::ExploreJoin;
use carbyne_runtime::{ExploreWakerTable, RemoteWakeNotify};
use carbyne_sim::{Config, Execution, FailureKind, MemoryModel, Strategy, explore, parse_replay};
use carbyne_sys::ProcessArgs;
use carbyne_sys::os::wait::WaitBarrier;
use carbyne_sys::sync::atomic::{AtomicU32, Ordering, spin_loop};

struct Stdout;

impl fmt::Write for Stdout {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = carbyne_sys::write_stdout_all(s.as_bytes());
        Ok(())
    }
}

fn fail(what: &str) -> ! {
    let _ = writeln!(Stdout, "FAIL: {what}");
    carbyne_sys::exit(1)
}

const fn tag(model: MemoryModel) -> &'static str {
    match model {
        MemoryModel::SeqCst => "sc",
        MemoryModel::Weak => "weak",
    }
}

struct Suite<'a> {
    filter: Option<&'a [u8]>,
    replay: Option<&'a [u8]>,
    ran: u32,
}

impl Suite<'_> {
    /// True if `name/model` contains the filter, or equals it when replaying.
    fn selected(&self, name: &str, model: MemoryModel) -> bool {
        let Some(filter) = self.filter else {
            return true;
        };
        let mut full = [0u8; 96];
        let mut len = 0;
        for byte in name.bytes().chain(*b"/").chain(tag(model).bytes()) {
            full[len] = byte;
            len += 1;
        }
        let full = &full[..len];
        if self.replay.is_some() {
            full == filter
        } else {
            filter.is_empty() || full.windows(filter.len()).any(|w| w == filter)
        }
    }

    fn run<F>(
        &mut self,
        scratch: &mut Scratch<'_>,
        name: &'static str,
        threads: &[&'static str],
        model: MemoryModel,
        strategy: Strategy<'_>,
        scenario: &mut F,
    ) where
        F: FnMut(&mut Arena<'_>, &mut Execution<'_>) -> Result<(), &'static str>,
    {
        if !self.selected(name, model) {
            return;
        }
        self.ran += 1;

        let mut choices = [0u8; 4096];
        let buf = &mut choices;
        let replayed = self.replay.map(move |text| {
            parse_replay(text, buf)
                .unwrap_or_else(|| fail("CARBYNE_EXPLORE_REPLAY is not a list of numbers"))
        });
        let strategy = replayed.map_or(strategy, Strategy::Replay);
        let must_exhaust = matches!(strategy, Strategy::Dpor);

        let mut arena = scratch.scope();
        let mut config = Config::new(name, threads, model, strategy);
        config.max_branches = 4096;
        let failure = match explore(&mut arena, &config, &mut *scenario) {
            Ok(summary) => {
                if must_exhaust && !summary.exhausted {
                    fail("an exhaustive scenario stopped early");
                }
                let _ = writeln!(
                    Stdout,
                    "  ok {name}/{:<4} {:<6} executions={} longest={} stale_reads={} ms={}",
                    tag(model),
                    strategy.name(),
                    summary.executions,
                    summary.longest,
                    summary.stale_reads,
                    summary.elapsed_ns / 1_000_000
                );
                return;
            }
            Err(failure) => failure,
        };
        let _ = write!(Stdout, "{failure}");

        // A schedule with fewer preemptions is easier to read, if one fails too.
        config.max_executions = Some(200_000);
        for bound in 0..=2 {
            if self.replay.is_some() {
                break;
            }
            config.strategy = Strategy::Dfs {
                max_preemptions: Some(bound),
            };
            if let Err(simpler) = explore(&mut arena, &config, &mut *scenario)
                && !matches!(simpler.kind, FailureKind::Setup(_))
            {
                if simpler.replay != failure.replay {
                    let _ = writeln!(Stdout, "  it also fails with at most {bound} preemptions:");
                    let _ = write!(Stdout, "{simpler}");
                }
                break;
            }
        }
        let _ = writeln!(
            Stdout,
            "  rerun with CARBYNE_EXPLORE_FILTER={name}/{} and a replay line above",
            tag(model)
        );
        fail(name);
    }

    /// Covers every schedule of `scenario` under both memory models.
    fn exhaustive<F>(
        &mut self,
        scratch: &mut Scratch<'_>,
        name: &'static str,
        threads: &[&'static str],
        mut scenario: F,
    ) where
        F: FnMut(&mut Arena<'_>, &mut Execution<'_>) -> Result<(), &'static str>,
    {
        for model in [MemoryModel::SeqCst, MemoryModel::Weak] {
            self.run(scratch, name, threads, model, Strategy::Dpor, &mut scenario);
        }
    }

    /// Runs `executions` random schedules of a scenario too large to cover, under weak memory.
    fn sampled<F>(
        &mut self,
        scratch: &mut Scratch<'_>,
        name: &'static str,
        threads: &[&'static str],
        executions: u64,
        mut scenario: F,
    ) where
        F: FnMut(&mut Arena<'_>, &mut Execution<'_>) -> Result<(), &'static str>,
    {
        let strategy = Strategy::Pct {
            seed: 0x5EED_2026,
            executions,
            depth: 3,
        };
        self.run(
            scratch,
            name,
            threads,
            MemoryModel::Weak,
            strategy,
            &mut scenario,
        );
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Dekker sleep/wake handshake: a receiver that decides to park while a message is still in
/// flight must get a wakeup.
fn smp_sleep_wake(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "smp_sleep_wake",
        &["sender", "receiver"],
        |arena, exec| {
            let mesh = SmpMesh::<u64>::new_in(arena, 2, 2).map_err(|_| "SmpMesh::new_in")?;
            let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
            let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;
            let (mut got, mut parked) = (0, false);
            let (got_out, parked_out) = (&mut got, &mut parked);

            exec.run(&mut [
                &mut move || {
                    let _ = ep0.local().try_send(ShardId::new(1), 0xA0);
                    Ok(())
                },
                &mut move || {
                    let local = ep1.local();
                    let _ = local.poll_inbound_waiters();
                    *got_out = local.drain_from(ShardId::new(0), 4, |_| {});
                    *parked_out = *got_out < 1 && local.prepare_sleep() == SleepDecision::CanPark;
                    Ok(())
                },
            ])?;

            if parked && got < 1 && mesh.wakeups_received(ShardId::new(1)) == 0 {
                return Err("the receiver parked with a message in flight and no wakeup");
            }
            Ok(())
        },
    );

    // Two sends in a row take the path where the pending-senders bit is already set.
    suite.exhaustive(
        scratch,
        "smp_sleep_wake_two_sends",
        &["sender", "receiver"],
        |arena, exec| {
            let mesh = SmpMesh::<u64>::new_in(arena, 2, 4).map_err(|_| "SmpMesh::new_in")?;
            let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
            let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;
            let (mut got, mut parked) = (0, false);
            let (got_out, parked_out) = (&mut got, &mut parked);

            exec.run(&mut [
                &mut move || {
                    let local = ep0.local();
                    let _ = local.try_send(ShardId::new(1), 1);
                    let _ = local.try_send(ShardId::new(1), 2);
                    Ok(())
                },
                &mut move || {
                    let local = ep1.local();
                    let _ = local.poll_inbound_waiters();
                    *got_out = local.drain_from(ShardId::new(0), 4, |_| {});
                    *parked_out = *got_out < 2 && local.prepare_sleep() == SleepDecision::CanPark;
                    Ok(())
                },
            ])?;

            if parked && got < 2 && mesh.wakeups_received(ShardId::new(1)) == 0 {
                return Err("the receiver parked with a message in flight and no wakeup");
            }
            Ok(())
        },
    );
}

/// Two senders and one receiver on the same handshake.
fn smp_sleep_wake_two_senders(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "smp_sleep_wake_two_senders",
        &["sender-0", "sender-1", "receiver"],
        |arena, exec| {
            let mesh = SmpMesh::<u64>::new_in(arena, 3, 2).map_err(|_| "SmpMesh::new_in")?;
            let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
            let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;
            let ep2 = mesh.claim_endpoint(ShardId::new(2)).ok_or("claim 2")?;
            let (mut got, mut parked) = (0, false);
            let (got_out, parked_out) = (&mut got, &mut parked);

            exec.run(&mut [
                &mut move || {
                    let _ = ep0.local().try_send(ShardId::new(2), 0xA0);
                    Ok(())
                },
                &mut move || {
                    let _ = ep1.local().try_send(ShardId::new(2), 0xC0);
                    Ok(())
                },
                &mut move || {
                    let local = ep2.local();
                    let _ = local.poll_inbound_waiters();
                    *got_out = local.drain_from(ShardId::new(0), 4, |_| {})
                        + local.drain_from(ShardId::new(1), 4, |_| {});
                    *parked_out = *got_out < 2 && local.prepare_sleep() == SleepDecision::CanPark;
                    Ok(())
                },
            ])?;

            if parked && got < 2 && mesh.wakeups_received(ShardId::new(2)) == 0 {
                return Err("the receiver parked with a message in flight and no wakeup");
            }
            Ok(())
        },
    );
}

/// A capacity-2 ring wraps on the third message: everything arrives once and in order.
fn smp_ring_wraparound(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "smp_ring_wraparound",
        &["producer", "consumer"],
        |arena, exec| {
            let mesh = SmpMesh::<u64>::new_in(arena, 2, 2).map_err(|_| "SmpMesh::new_in")?;
            let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
            let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;

            exec.run(&mut [
                &mut move || {
                    let local = ep0.local();
                    let messages = [10u64, 20, 30];
                    let mut sent = 0;
                    while sent < messages.len() {
                        sent += local.send_batch_copy(ShardId::new(1), &messages[sent..]);
                        if sent < messages.len() {
                            spin_loop();
                        }
                    }
                    Ok(())
                },
                &mut move || {
                    let local = ep1.local();
                    let mut expected = 10u64;
                    let mut buf = [MaybeUninit::<u64>::uninit(); 2];
                    while expected <= 30 {
                        let batch = local.recv_batch_uninit(ShardId::new(0), &mut buf);
                        if batch.is_empty() {
                            spin_loop();
                        }
                        for &value in batch.iter() {
                            if value != expected {
                                return Err("a message was lost, repeated or reordered");
                            }
                            expected += 10;
                        }
                    }
                    Ok(())
                },
            ])
        },
    );
}

/// Shutdown racing with a send and with a receiver that parks: the receiver always exits.
fn smp_shutdown(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "smp_shutdown",
        &["sender", "receiver", "shutdown"],
        |arena, exec| {
            let mesh = SmpMesh::<u64>::new_in(arena, 2, 2).map_err(|_| "SmpMesh::new_in")?;
            let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
            let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;
            let mesh = &mesh;

            exec.run(&mut [
                &mut move || {
                    let _ = ep0.local().try_send(ShardId::new(1), 42);
                    Ok(())
                },
                &mut move || {
                    while !mesh.is_shutdown_requested() {
                        let local = ep1.local();
                        let _ = local.poll_inbound_waiters();
                        let _ = local.drain_from(ShardId::new(0), 4, |_| {});
                        if !mesh.is_shutdown_requested() {
                            ep1.park_on_futex(None);
                        }
                    }
                    Ok(())
                },
                &mut move || {
                    mesh.request_shutdown();
                    Ok(())
                },
            ])
        },
    );
}

/// Four shards pass messages around a ring. Too many schedules to cover.
fn smp_ring_of_four(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    fn shard(ep: &SmpEndpoint<'_, '_, u64>, received: &AtomicU32) {
        let local = ep.local();
        let me = ep.shard_id().as_u16();
        let next = ShardId::new((me + 1) % 4);
        let prev = ShardId::new((me + 3) % 4);
        let (mut sent, mut got) = (0u32, 0u32);
        while sent < 2 || got < 2 {
            if sent < 2 && local.try_send(next, u64::from(sent)).is_ok() {
                sent += 1;
            }
            let drained = count(local.drain_from(prev, 2, |_| {}));
            got += drained;
            if drained == 0 && got < 2 {
                spin_loop();
            }
        }
        let _ = received.fetch_add(got, Ordering::Relaxed);
    }

    suite.sampled(
        scratch,
        "smp_ring_of_four",
        &["shard-0", "shard-1", "shard-2", "shard-3"],
        2_000,
        |arena, exec| {
            let mesh = SmpMesh::<u64>::new_in(arena, 4, 2).map_err(|_| "SmpMesh::new_in")?;
            let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
            let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;
            let ep2 = mesh.claim_endpoint(ShardId::new(2)).ok_or("claim 2")?;
            let ep3 = mesh.claim_endpoint(ShardId::new(3)).ok_or("claim 3")?;
            let received = AtomicU32::new(0);
            let received = &received;

            exec.run(&mut [
                &mut move || {
                    shard(&ep0, received);
                    Ok(())
                },
                &mut move || {
                    shard(&ep1, received);
                    Ok(())
                },
                &mut move || {
                    shard(&ep2, received);
                    Ok(())
                },
                &mut move || {
                    shard(&ep3, received);
                    Ok(())
                },
            ])?;

            if received.load(Ordering::Relaxed) != 8 {
                return Err("the ring lost a message");
            }
            Ok(())
        },
    );
}

struct CountingNotify(AtomicU32);

impl RemoteWakeNotify for CountingNotify {
    fn notify(&self) {
        let _ = self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn waker_table<'a>(arena: &mut Arena<'a>) -> Result<ExploreWakerTable<'a>, &'static str> {
    let notify = arena
        .alloc_val(CountingNotify(AtomicU32::new(0)))
        .map_err(|_| "alloc notify")?;
    ExploreWakerTable::new_in(arena, 4, Some(notify)).map_err(|_| "ExploreWakerTable::new_in")
}

/// A drain into a buffer smaller than the woken set, racing with a re-wake of a slot it
/// takes. The slot must stay wakeable afterwards.
fn waker_partial_drain(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "waker_partial_drain",
        &["drainer", "waker"],
        |arena, exec| {
            let table = waker_table(arena)?;
            table.bind_task_slot(0, 1);
            table.bind_task_slot(1, 1);
            let w0 = table.clone_waker(0).ok_or("clone waker 0")?;
            let w1 = table.clone_waker(1).ok_or("clone waker 1")?;
            // Two woken slots and room for one make the drain take the partial path.
            w0.wake_by_ref();
            w1.wake_by_ref();

            let mut drained = [0u32; 2];
            let mut first = [0u32; 1];
            let mut first_len = 0;
            let (table_ref, w0_ref) = (&table, &w0);
            let (first_out, first_len_out) = (&mut first, &mut first_len);
            exec.run(&mut [
                &mut move || {
                    *first_len_out = table_ref.drain_woken_batch(first_out);
                    Ok(())
                },
                &mut move || {
                    w0_ref.wake_by_ref();
                    Ok(())
                },
            ])?;

            let mut rest = [0u32; 4];
            let mut tally = |slots: &[u32]| {
                for &slot in slots {
                    if let Some(n) = drained.get_mut(slot as usize) {
                        *n += 1;
                    }
                }
            };
            tally(&first[..first_len]);
            loop {
                let n = table.drain_woken_batch(&mut rest);
                if n == 0 {
                    break;
                }
                tally(&rest[..n]);
            }
            if drained[0] == 0 || drained[1] == 0 {
                return Err("a wakeup was lost during the partial drain");
            }

            // A slot left marked woken but absent from the woken set ignores this wake.
            w0.wake_by_ref();
            let n = table.drain_woken_batch(&mut rest);
            if !rest[..n].contains(&0) {
                return Err("slot 0 can no longer be woken");
            }
            Ok(())
        },
    );
}

/// A stale waker from an earlier generation of a slot must not wake its new task.
fn waker_stale_generation(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "waker_stale_generation",
        &["stale-wake", "live-wake", "drainer"],
        |arena, exec| {
            let table = waker_table(arena)?;
            table.bind_task_slot(0, 1);
            let stale = table.clone_waker(0).ok_or("clone stale waker")?;
            table.clear_task_slot(0);
            table.bind_task_slot(0, 3);
            let live = table.clone_waker(0).ok_or("clone live waker")?;

            let mut drained = 0;
            let (table_ref, drained_out) = (&table, &mut drained);
            exec.run(&mut [
                &mut move || {
                    stale.wake_by_ref();
                    Ok(())
                },
                &mut move || {
                    live.wake_by_ref();
                    Ok(())
                },
                &mut move || {
                    let mut out = [0u32; 4];
                    *drained_out = table_ref.drain_woken_batch(&mut out);
                    Ok(())
                },
            ])?;

            let mut out = [0u32; 4];
            if drained + table.drain_woken_batch(&mut out) != 1 {
                return Err("expected exactly the live wakeup");
            }
            Ok(())
        },
    );
}

/// Unregistering a table waits out a waker that is being cloned and woken.
fn waker_unregister(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "waker_unregister",
        &["unregister", "waker"],
        |arena, exec| {
            let mut table = waker_table(arena)?;
            table.bind_task_slot(0, 1);
            let waker = table.clone_waker(0).ok_or("clone waker")?;

            exec.run(&mut [
                &mut move || {
                    table.unregister();
                    Ok(())
                },
                &mut move || {
                    #[allow(clippy::redundant_clone)]
                    waker.clone().wake_by_ref();
                    Ok(())
                },
            ])
        },
    );
}

/// Two buffers returned from other shards at once both reach the pool.
fn iopool_foreign_return(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "iopool_foreign_return",
        &["foreign-0", "foreign-1"],
        |arena, exec| {
            let pool =
                IoPool::new_in(arena, IoPoolConfig::page_4k(2, 4096)).map_err(|_| "IoPool")?;
            let mut bufs = [None, None];
            pool.try_acquire_batch(&mut bufs).map_err(|_| "acquire")?;
            let [b0, b1] = bufs;
            let mut f0 = b0.map(|b| b.into_foreign(ShardId::new(0)));
            let mut f1 = b1.map(|b| b.into_foreign(ShardId::new(0)));
            if f0.is_none() || f1.is_none() {
                return Err("acquire");
            }

            exec.run(&mut [
                &mut || {
                    drop(f0.take());
                    Ok(())
                },
                &mut || {
                    drop(f1.take());
                    Ok(())
                },
            ])?;

            let _ = pool.reap_foreign();
            if pool.available() != pool.capacity() {
                return Err("a returned buffer did not reach the pool");
            }
            Ok(())
        },
    );
}

/// Two shards each count one route, optionally while a third thread scrapes. No count is lost,
/// no series appears twice, and a label is never read half written.
fn count_routes(
    arena: &mut Arena<'_>,
    exec: &mut Execution<'_>,
    routes: [&str; 2],
    room: u32,
    scraping: bool,
) -> Result<(), &'static str> {
    const PAGE: usize = 8 * 1024;

    let mut cfg = RegistryConfig::new("x", 2);
    cfg.max_metrics = 1;
    cfg.max_series = room;
    let mut reg = Registry::new_in(arena, cfg).map_err(|_| "Registry::new_in")?;
    let hits = reg
        .counter("hits", "", "", [Label::text("r")])
        .map_err(|_| "counter")?;
    let tel = reg.finish().map_err(|_| "finish")?;
    let count = |shard: u16, route: &str, n: u64| {
        if route.is_empty() {
            return Ok(());
        }

        let shard = tel.claim(ShardId::new(shard)).ok_or("claim")?;
        shard.counter(hits, [shard.text(route)]).add(n);
        Ok(())
    };

    let mut during = ByteBuf::new_in(arena, PAGE).map_err(|_| "page")?;
    let mut after = ByteBuf::new_in(arena, PAGE).map_err(|_| "page")?;
    let scrape = |page: &mut ByteBuf<'_>| match tel.scrape(TextFormat::Prometheus).fill(page) {
        Ok(true) => Ok(()),
        _ => Err("fill"),
    };
    let mut first = || count(0, routes[0], 3);
    let mut second = || count(1, routes[1], 5);
    let mut scraper = || scrape(&mut during);
    match (scraping, routes[1].is_empty()) {
        (false, _) => exec.run(&mut [&mut first, &mut second])?,
        (true, true) => exec.run(&mut [&mut first, &mut scraper])?,
        (true, false) => exec.run(&mut [&mut first, &mut second, &mut scraper])?,
    }

    scrape(&mut after)?;
    let expected = if routes[1].is_empty() { 3 } else { 8 };
    if total_hits(&after)? != expected {
        return Err("a count was lost");
    }

    if ![0, 3, 5, 8].contains(&total_hits(&during)?) {
        return Err("a scrape saw a count that never was");
    }

    Ok(())
}

/// Sum over the series of `hits_total` in `page`, each of which must appear once.
fn total_hits(page: &ByteBuf<'_>) -> Result<u64, &'static str> {
    let page = core::str::from_utf8(page.as_bytes()).map_err(|_| "UTF-8")?;
    let samples = page.lines().filter(|l| l.starts_with("hits_total"));
    let mut sum = 0u64;
    let mut known = 0;
    for series in ["r=\"/a-route\"", "r=\"/b-route\"", "otel_metric_overflow"] {
        let mut lines = samples.clone().filter(|l| l.contains(series));
        if let Some(line) = lines.next() {
            let (_, value) = line.rsplit_once(' ').ok_or("a line has no value")?;
            sum += value
                .parse::<u64>()
                .map_err(|_| "a value is not a number")?;
            known += 1;
        }

        if lines.next().is_some() {
            return Err("a series was written twice");
        }
    }

    if samples.count() == known {
        Ok(sum)
    } else {
        Err("torn label")
    }
}

fn metric_series(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    const SAME: [&str; 2] = ["/a-route", "/a-route"];
    const DIFFERENT: [&str; 2] = ["/a-route", "/b-route"];

    let shards = ["shard-0", "shard-1"];
    for (name, routes, room) in [
        ("metrics_same_series", SAME, 2),
        ("metrics_two_series", DIFFERENT, 2),
        ("metrics_full_table", DIFFERENT, 1),
    ] {
        suite.exhaustive(scratch, name, &shards, |arena, exec| {
            count_routes(arena, exec, routes, room, false)
        });
    }

    suite.exhaustive(
        scratch,
        "metrics_new_series_scraped",
        &["shard-0", "scraper"],
        |arena, exec| count_routes(arena, exec, ["/a-route", ""], 1, true),
    );
    suite.sampled(
        scratch,
        "metrics_two_series_scraped",
        &["shard-0", "shard-1", "scraper"],
        20_000,
        |arena, exec| count_routes(arena, exec, DIFFERENT, 1, true),
    );
}

/// A barrier used for two generations elects one leader in each.
fn wait_barrier(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "wait_barrier_two_generations",
        &["party-0", "party-1"],
        |_, exec| {
            let barrier = WaitBarrier::new(2);
            let leaders = [const { AtomicU32::new(0) }; 2];
            let party = || {
                || {
                    for generation in &leaders {
                        if barrier.wait() {
                            let _ = generation.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Ok(())
                }
            };
            let (mut p0, mut p1) = (party(), party());
            exec.run(&mut [&mut p0, &mut p1])?;

            if leaders.iter().any(|l| l.load(Ordering::Relaxed) != 1) {
                return Err("a generation did not elect exactly one leader");
            }
            Ok(())
        },
    );

    // A party that never starts is credited, so the ones already waiting are released.
    suite.exhaustive(
        scratch,
        "wait_barrier_abort",
        &["waiter-0", "waiter-1", "aborter"],
        |_, exec| {
            let barrier = WaitBarrier::new(3);
            let barrier = &barrier;
            exec.run(&mut [
                &mut move || {
                    let _ = barrier.wait();
                    Ok(())
                },
                &mut move || {
                    let _ = barrier.wait();
                    Ok(())
                },
                &mut move || {
                    barrier.arrive_aborted(1);
                    Ok(())
                },
            ])
        },
    );
}

/// Counts its drops through a plain atomic the explorer does not schedule on.
struct Tracked<'a>(&'a CoreAtomicU32);

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        let _ = self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A join racing with two drops of the same thread (a sibling's handle and the scope exit):
/// nobody hangs, and the thread's output is handed out or dropped exactly once.
fn thread_join(suite: &mut Suite<'_>, scratch: &mut Scratch<'_>) {
    suite.exhaustive(
        scratch,
        "thread_join_drop_harvest",
        &["join", "drop-0", "drop-1"],
        |_, exec| {
            let drops = CoreAtomicU32::new(0);
            let state = ExploreJoin::finished(Tracked(&drops));
            let state = &state;

            exec.run(&mut [
                &mut move || {
                    // A harvested output is dropped here, any other by one of the drops.
                    drop(state.join());
                    Ok(())
                },
                &mut move || {
                    state.join_and_drop();
                    Ok(())
                },
                &mut move || {
                    state.join_and_drop();
                    Ok(())
                },
            ])?;

            if drops.load(Ordering::Relaxed) != 1 {
                return Err("the thread's output was not dropped exactly once");
            }
            Ok(())
        },
    );
}

fn suite_main(args: ProcessArgs) -> i32 {
    let mut suite = Suite {
        filter: args.env(b"CARBYNE_EXPLORE_FILTER"),
        replay: args.env(b"CARBYNE_EXPLORE_REPLAY"),
        ran: 0,
    };
    if suite.replay.is_some() && suite.filter.is_none() {
        fail("CARBYNE_EXPLORE_REPLAY needs CARBYNE_EXPLORE_FILTER=name/model");
    }

    let Ok(mut map) = MemoryMap::new(8 * 1024 * 1024, &args) else {
        fail("MemoryMap failed");
    };
    let mut arena = map.arena();
    let Ok(mut scratch) = arena.carve_scratch(6 * 1024 * 1024, Align::PAGE_4K) else {
        fail("carve_scratch failed");
    };

    let _ = writeln!(Stdout, "carbyne explore_suite");
    smp_sleep_wake(&mut suite, &mut scratch);
    smp_ring_wraparound(&mut suite, &mut scratch);
    smp_shutdown(&mut suite, &mut scratch);
    waker_partial_drain(&mut suite, &mut scratch);
    waker_stale_generation(&mut suite, &mut scratch);
    waker_unregister(&mut suite, &mut scratch);
    iopool_foreign_return(&mut suite, &mut scratch);
    metric_series(&mut suite, &mut scratch);
    wait_barrier(&mut suite, &mut scratch);
    thread_join(&mut suite, &mut scratch);
    smp_sleep_wake_two_senders(&mut suite, &mut scratch);
    smp_ring_of_four(&mut suite, &mut scratch);

    if suite.ran == 0 {
        fail("the filter matches no scenario");
    }
    let _ = writeln!(Stdout, "explore_suite: ok ({} runs)", suite.ran);
    0
}

carbyne_sys::entry!(suite_main);
