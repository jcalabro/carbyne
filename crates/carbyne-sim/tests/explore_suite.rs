//! Exhaustive & probabilistic concurrency exploration suite (`just explore`).
//!
//! Exercises Carbyne's real lock-free primitives (`SmpMesh`, `WakerTable`, `IoPool`, `WaitBarrier`,
//! `thread::scope`) under both Sequential Consistency (Source-DPOR) and RC11 weak memory.

#![no_std]
#![no_main]

use core::fmt::{self, Write as _};
use core::mem::MaybeUninit;

use carbyne_alloc::{Align, MemoryMap, Scratch};
use carbyne_io::{IoPool, IoPoolConfig, ShardId};
use carbyne_runtime::sync::smp::{SleepDecision, SmpMesh};
use carbyne_runtime::{ExploreWakerTable, RemoteWakeNotify};
use carbyne_sim::{
    ConcurConfig, ConcurSummary, ConcurrencyExplorer, ExploreStrategy, FailureKind, MemoryModel,
};
use carbyne_sys::ProcessArgs;
use carbyne_sys::os::wait::WaitBarrier;
use carbyne_sys::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

struct StdoutWriter;

impl fmt::Write for StdoutWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = carbyne_sys::write_stdout_all(s.as_bytes());
        Ok(())
    }
}

fn log_summary(name: &str, model: MemoryModel, strat: &str, s: ConcurSummary) {
    let mut w = StdoutWriter;
    let ms = s.elapsed_ns / 1_000_000;
    let _ = writeln!(
        w,
        "  [PASS] {:<38} {:<6} {:<17} schedules={:<6} max_steps={:<3} max_pre={:<2} weak_reads={:<5} exhausted={:<5} ({ms} ms)",
        name,
        model.name(),
        strat,
        s.schedules_explored,
        s.max_steps_reached,
        s.max_preemptions_seen,
        s.weak_reads_explored,
        s.exhausted_all,
    );
}

fn fail_msg(code: i32, msg: &str) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"explore_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg.as_bytes());
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
}

fn run_expect_pass<F>(
    scratch: &mut Scratch<'_>,
    mut cfg: ConcurConfig,
    names: &[&'static str],
    replay_env: Option<&[u8]>,
    filter_env: Option<&[u8]>,
    scenario: F,
) where
    F: FnMut(
        &mut carbyne_alloc::Arena<'_>,
        &mut carbyne_sim::ConcurScope<'_>,
    ) -> Result<(), &'static str>,
{
    if let Some(f) = filter_env
        && !cfg.scenario_name.as_bytes().starts_with(f)
    {
        return;
    }

    if let Some(rep) = replay_env
        && let Some(replayed) = cfg.with_replay_csv(rep)
    {
        cfg = replayed;
    }

    let strat_name = cfg.strategy.name();
    let model = cfg.memory_model;
    let name = cfg.scenario_name;
    match ConcurrencyExplorer::explore(scratch, cfg, names, scenario) {
        Ok(sum) => {
            if sum.schedules_explored == 0 {
                fail_msg(2, "explored 0 schedules");
            }
            log_summary(name, model, strat_name, sum);
        }
        Err(fail) => {
            fail.print_stderr();
            carbyne_sys::exit(10);
        }
    }
}

// ============================================================================
// Self-tests: prove SC DPOR and RC11 Weak-Memory engines refute real bugs
// ============================================================================

fn selftest_sc_race_and_replay(scratch: &mut Scratch<'_>) {
    let cfg = ConcurConfig::dpor("selftest_sc_race", MemoryModel::SeqCst);
    let res = ConcurrencyExplorer::explore(scratch, cfg, &["inc-0", "inc-1"], |_arena, scope| {
        let counter = AtomicU32::new(0);
        let c_ref = &counter;
        scope.run(|s| {
            s.spawn(0, move || {
                let v = c_ref.load(Ordering::SeqCst);
                c_ref.store(v + 1, Ordering::SeqCst);
                Ok(())
            });
            s.spawn(1, move || {
                let v = c_ref.load(Ordering::SeqCst);
                c_ref.store(v + 1, Ordering::SeqCst);
                Ok(())
            });
        })?;
        if counter.load(Ordering::SeqCst) != 2 {
            return Err("lost increment (non-atomic read-modify-write)");
        }
        Ok(())
    });

    let Err(fail) = res else {
        fail_msg(
            11,
            "selftest_sc_race should have been refuted under SC DPOR",
        );
    };
    if fail.trace_len == 0 || fail.replay_len == 0 {
        fail_msg(12, "selftest_sc_race missing trace or replay vector");
    }

    // Verify deterministic replay reproduces the exact same failure on schedule #1!
    let replay_cfg = ConcurConfig {
        scenario_name: "selftest_sc_race_replay",
        strategy: ExploreStrategy::Replay {
            choices: fail.replay_choices,
            len: fail.replay_len,
        },
        memory_model: MemoryModel::SeqCst,
        max_schedules: 1,
        max_steps: 64,
        shrink_on_failure: false,
    };
    let replay_res =
        ConcurrencyExplorer::explore(scratch, replay_cfg, &["inc-0", "inc-1"], |_arena, scope| {
            let counter = AtomicU32::new(0);
            let c_ref = &counter;
            scope.run(|s| {
                s.spawn(0, move || {
                    let v = c_ref.load(Ordering::SeqCst);
                    c_ref.store(v + 1, Ordering::SeqCst);
                    Ok(())
                });
                s.spawn(1, move || {
                    let v = c_ref.load(Ordering::SeqCst);
                    c_ref.store(v + 1, Ordering::SeqCst);
                    Ok(())
                });
            })?;
            if counter.load(Ordering::SeqCst) != 2 {
                return Err("lost increment (non-atomic read-modify-write)");
            }
            Ok(())
        });

    if !matches!(replay_res, Err(f) if f.kind == FailureKind::Invariant("lost increment (non-atomic read-modify-write)"))
    {
        fail_msg(
            13,
            "selftest_sc_race deterministic replay did not reproduce failure",
        );
    }

    let mut w = StdoutWriter;
    let _ = writeln!(
        w,
        "  [PASS] selftest_sc_race_refute_and_replay     SeqCst Source-DPOR       refuted+shrunk+replayed (preemptions={})",
        fail.preemptions
    );
}

fn selftest_rc11_weak_dekker_and_mp(scratch: &mut Scratch<'_>) {
    // 1. Broken Dekker (Release/Acquire instead of SeqCst): passes SC, MUST FAIL RC11!
    let broken_dekker = |_arena: &mut carbyne_alloc::Arena<'_>,
                         scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let x = AtomicU32::new(0);
        let y = AtomicU32::new(0);
        let r0 = AtomicU32::new(9);
        let r1 = AtomicU32::new(9);
        let (xr, yr, r0r, r1r) = (&x, &y, &r0, &r1);
        scope.run(|s| {
            s.spawn(0, move || {
                xr.store(1, Ordering::Release);
                r0r.store(yr.load(Ordering::Acquire), Ordering::Relaxed);
                Ok(())
            });
            s.spawn(1, move || {
                yr.store(1, Ordering::Release);
                r1r.store(xr.load(Ordering::Acquire), Ordering::Relaxed);
                Ok(())
            });
        })?;
        if r0.load(Ordering::Relaxed) == 0 && r1.load(Ordering::Relaxed) == 0 {
            return Err("weak-memory Dekker violation: both threads observed 0");
        }
        Ok(())
    };

    let sc_res = ConcurrencyExplorer::explore(
        scratch,
        ConcurConfig::dpor("selftest_broken_dekker_sc", MemoryModel::SeqCst),
        &["t0", "t1"],
        broken_dekker,
    );
    if sc_res.is_err() {
        fail_msg(14, "broken Dekker unexpectedly failed under SeqCst");
    }

    let rc11_res = ConcurrencyExplorer::explore(
        scratch,
        ConcurConfig::dpor("selftest_broken_dekker_rc11", MemoryModel::Rc11),
        &["t0", "t1"],
        broken_dekker,
    );
    if rc11_res.is_ok() {
        fail_msg(
            15,
            "RC11 engine FAILED to catch broken Release/Acquire Dekker!",
        );
    }

    // 2. Correct Dekker (SeqCst): MUST PASS under RC11!
    let ok_dekker = ConcurrencyExplorer::explore(
        scratch,
        ConcurConfig::dpor("selftest_seqcst_dekker_rc11", MemoryModel::Rc11),
        &["t0", "t1"],
        |_arena, scope| {
            let x = AtomicU32::new(0);
            let y = AtomicU32::new(0);
            let r0 = AtomicU32::new(9);
            let r1 = AtomicU32::new(9);
            let (xr, yr, r0r, r1r) = (&x, &y, &r0, &r1);
            scope.run(|s| {
                s.spawn(0, move || {
                    xr.store(1, Ordering::SeqCst);
                    r0r.store(yr.load(Ordering::SeqCst), Ordering::Relaxed);
                    Ok(())
                });
                s.spawn(1, move || {
                    yr.store(1, Ordering::SeqCst);
                    r1r.store(xr.load(Ordering::SeqCst), Ordering::Relaxed);
                    Ok(())
                });
            })?;
            if r0.load(Ordering::Relaxed) == 0 && r1.load(Ordering::Relaxed) == 0 {
                return Err("SeqCst Dekker violated!");
            }
            Ok(())
        },
    );
    let Ok(sum) = ok_dekker else {
        fail_msg(16, "correct SeqCst Dekker failed under RC11");
    };
    log_summary(
        "selftest_rc11_dekker_refute_and_pass",
        MemoryModel::Rc11,
        "Source-DPOR",
        sum,
    );
}

// ============================================================================
// Scenario 1: Real SmpMesh Dekker Sleep/Wake Handshake (replaces formal model)
// ============================================================================

fn scenario_smp_dekker_3thread(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(mesh) = SmpMesh::<u64>::new_in(arena, 3, 2) else {
            return Err("SmpMesh::new_in failed");
        };
        let Some(mut ep0) = mesh.claim_endpoint(ShardId::new(0)) else {
            return Err("claim 0 failed");
        };
        let Some(mut ep1) = mesh.claim_endpoint(ShardId::new(1)) else {
            return Err("claim 1 failed");
        };
        let Some(mut ep2) = mesh.claim_endpoint(ShardId::new(2)) else {
            return Err("claim 2 failed");
        };

        let rx_count = AtomicU32::new(0);
        let parked = AtomicBool::new(false);
        let rx_ref = &rx_count;
        let parked_ref = &parked;
        let (ep0_r, ep1_r, ep2_r) = (&mut ep0, &mut ep1, &mut ep2);

        scope.run(|s| {
            s.spawn(0, move || {
                let _ = ep0_r.local().try_send(ShardId::new(2), 0xA0);
                Ok(())
            });
            s.spawn(1, move || {
                let _ = ep1_r.local().try_send(ShardId::new(2), 0xC0);
                Ok(())
            });
            s.spawn(2, move || {
                let loc = ep2_r.local();
                let _ = loc.poll_inbound_waiters();
                let mut got = 0u32;
                got += u32::try_from(loc.drain_from(ShardId::new(0), 4, |_| {})).unwrap_or(0);
                got += u32::try_from(loc.drain_from(ShardId::new(1), 4, |_| {})).unwrap_or(0);
                rx_ref.store(got, Ordering::Relaxed);
                if got < 2 && loc.prepare_sleep() == SleepDecision::CanPark {
                    parked_ref.store(true, Ordering::Relaxed);
                }
                Ok(())
            });
        })?;

        let got = rx_count.load(Ordering::Relaxed);
        let did_park = parked.load(Ordering::Relaxed);
        let wakes = mesh.wakeups_received(ShardId::new(2));
        if did_park && got < 2 && wakes == 0 {
            return Err(
                "REAL SmpMesh lost wakeup: receiver parked with undrained msgs and 0 wakes!",
            );
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("smp_dekker_3thread_sc", MemoryModel::SeqCst).with_max_schedules(15_000),
        &["sender-0", "sender-1", "receiver"],
        replay,
        filter,
        run,
    );

    run_expect_pass(
        scratch,
        ConcurConfig::preemption_bounded("smp_dekker_3thread_rc11", MemoryModel::Rc11, 2),
        &["sender-0", "sender-1", "receiver"],
        replay,
        filter,
        run,
    );
}

fn scenario_smp_multimsg_fastpath(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(mesh) = SmpMesh::<u64>::new_in(arena, 2, 4) else {
            return Err("SmpMesh::new_in failed");
        };
        let Some(mut ep0) = mesh.claim_endpoint(ShardId::new(0)) else {
            return Err("claim 0 failed");
        };
        let Some(mut ep1) = mesh.claim_endpoint(ShardId::new(1)) else {
            return Err("claim 1 failed");
        };

        let rx_count = AtomicU32::new(0);
        let parked = AtomicBool::new(false);
        let rx_ref = &rx_count;
        let parked_ref = &parked;
        let (ep0_r, ep1_r) = (&mut ep0, &mut ep1);

        scope.run(|s| {
            s.spawn(0, move || {
                // Two back-to-back sends exercise the `pending_senders_mask` already-set `fence(SeqCst)` path!
                let loc = ep0_r.local();
                let _ = loc.try_send(ShardId::new(1), 1);
                let _ = loc.try_send(ShardId::new(1), 2);
                Ok(())
            });
            s.spawn(1, move || {
                let loc = ep1_r.local();
                let _ = loc.poll_inbound_waiters();
                let got = u32::try_from(loc.drain_from(ShardId::new(0), 4, |_| {})).unwrap_or(0);
                rx_ref.store(got, Ordering::Relaxed);
                if got < 2 && loc.prepare_sleep() == SleepDecision::CanPark {
                    parked_ref.store(true, Ordering::Relaxed);
                }
                Ok(())
            });
        })?;

        let got = rx_count.load(Ordering::Relaxed);
        let did_park = parked.load(Ordering::Relaxed);
        let wakes = mesh.wakeups_received(ShardId::new(1));
        if did_park && got < 2 && wakes == 0 {
            return Err("SmpMesh multi-msg fast-path lost wakeup!");
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("smp_multimsg_fastpath_sc", MemoryModel::SeqCst),
        &["sender", "receiver"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::dpor("smp_multimsg_fastpath_rc11", MemoryModel::Rc11)
            .with_max_schedules(15_000),
        &["sender", "receiver"],
        replay,
        filter,
        run,
    );
}

// ============================================================================
// Scenario 2: SmpMesh SPSC Ring FIFO + Wrap-Around + Backpressure
// ============================================================================

fn scenario_smp_spsc_wraparound(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        // Capacity 2 forces wrap-around on message #3.
        let Ok(mesh) = SmpMesh::<u64>::new_in(arena, 2, 2) else {
            return Err("SmpMesh::new_in failed");
        };
        let Some(ep0) = mesh.claim_endpoint(ShardId::new(0)) else {
            return Err("claim 0 failed");
        };
        let Some(ep1) = mesh.claim_endpoint(ShardId::new(1)) else {
            return Err("claim 1 failed");
        };

        let received_sum = AtomicU64::new(0);
        let order_ok = AtomicBool::new(true);
        let sum_ref = &received_sum;
        let ok_ref = &order_ok;

        scope.run(|s| {
            s.spawn(0, move || {
                let loc = ep0.local();
                let msgs = [10u64, 20, 30];
                let mut sent = 0usize;
                while sent < msgs.len() {
                    let n = loc.send_batch_copy(ShardId::new(1), &msgs[sent..]);
                    sent += n;
                    if sent < msgs.len() {
                        carbyne_sys::sync::atomic::spin_loop();
                    }
                }
                Ok(())
            });
            s.spawn(1, move || {
                let loc = ep1.local();
                let mut expected = 10u64;
                let mut got = 0usize;
                let mut buf = [MaybeUninit::<u64>::uninit(); 2];
                while got < 3 {
                    let slice = loc.recv_batch_uninit(ShardId::new(0), &mut buf);
                    if slice.is_empty() {
                        carbyne_sys::sync::atomic::spin_loop();
                        continue;
                    }
                    for &v in slice.iter() {
                        if v != expected {
                            ok_ref.store(false, Ordering::Relaxed);
                        }
                        expected += 10;
                        let _ = sum_ref.fetch_add(v, Ordering::Relaxed);
                        got += 1;
                    }
                }
                Ok(())
            });
        })?;

        if !order_ok.load(Ordering::Relaxed) || received_sum.load(Ordering::Relaxed) != 60 {
            return Err("SPSC wrap-around lost, duplicated, or reordered messages");
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("smp_spsc_wraparound_sc", MemoryModel::SeqCst)
            .with_max_schedules(15_000),
        &["producer", "consumer"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::preemption_bounded("smp_spsc_wraparound_rc11", MemoryModel::Rc11, 2)
            .with_max_schedules(15_000),
        &["producer", "consumer"],
        replay,
        filter,
        run,
    );
}

// ============================================================================
// Scenario 3: WakerTable / WakerPage (Partial Drain, Full Drain, Unregister)
// ============================================================================

struct CountingNotify(AtomicU32);

impl RemoteWakeNotify for CountingNotify {
    fn notify(&self) {
        let _ = self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn scenario_waker_partial_drain(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(notify) = arena.alloc_val(CountingNotify(AtomicU32::new(0))) else {
            return Err("alloc notify failed");
        };
        let Ok(table) = ExploreWakerTable::new_in(arena, 4, Some(notify)) else {
            return Err("ExploreWakerTable::new_in failed");
        };
        table.bind_task_slot(0, 1);
        table.bind_task_slot(1, 1);

        let Some(w0_init) = table.clone_waker(0) else {
            return Err("clone w0 failed");
        };
        let Some(w1_init) = table.clone_waker(1) else {
            return Err("clone w1 failed");
        };
        let Some(w0_concurrent) = table.clone_waker(0) else {
            return Err("clone w0_concurrent failed");
        };

        // Pre-wake both slots 0 and 1 so `cur.count_ones() == 2 > out.len() == 1` triggers the
        // partial-word drain branch in `WakerPage::drain_woken_batch`!
        w0_init.wake_by_ref();
        w1_init.wake_by_ref();

        let drained_slot0 = AtomicU32::new(0);
        let drained_slot1 = AtomicU32::new(0);
        let t_ref = &table;
        let d0_ref = &drained_slot0;
        let d1_ref = &drained_slot1;

        scope.run(|s| {
            s.spawn(0, move || {
                // Partial drain (`out.len() == 1`) while slot 0 is concurrently re-woken!
                let mut out = [0u32; 1];
                let n = t_ref.drain_woken_batch(&mut out);
                for &slot in out.iter().take(n) {
                    if slot == 0 {
                        let _ = d0_ref.fetch_add(1, Ordering::Relaxed);
                    } else if slot == 1 {
                        let _ = d1_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(())
            });
            s.spawn(1, move || {
                w0_concurrent.wake_by_ref();
                Ok(())
            });
        })?;

        // Drain everything remaining after both threads finish.
        let mut rem = [0u32; 4];
        for _ in 0..4 {
            let n = table.drain_woken_batch(&mut rem);
            if n == 0 {
                break;
            }
            for &slot in rem.iter().take(n) {
                if slot == 0 {
                    let _ = drained_slot0.fetch_add(1, Ordering::Relaxed);
                } else if slot == 1 {
                    let _ = drained_slot1.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Now wake slot 0 ONE MORE TIME on a quiet table. If slot 0 was wedged (SLOT_WOKEN_BIT=1
        // with remote_words bit=0), this wake becomes a silent no-op and `drain_woken_batch` returns 0!
        w0_init.wake_by_ref();
        let after = table.drain_woken_batch(&mut rem);
        let saw_slot0_after = rem.iter().take(after).any(|&s| s == 0);

        if drained_slot0.load(Ordering::Relaxed) == 0 || drained_slot1.load(Ordering::Relaxed) == 0
        {
            return Err("WakerTable lost initial wakeup during partial drain");
        }
        if !saw_slot0_after {
            return Err(
                "WakerTable WEDGED slot 0: SLOT_WOKEN_BIT stuck at 1 while remote_words bit is 0!",
            );
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("waker_partial_drain_sc", MemoryModel::SeqCst),
        &["drainer", "waker"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::dpor("waker_partial_drain_rc11", MemoryModel::Rc11),
        &["drainer", "waker"],
        replay,
        filter,
        run,
    );
}

fn scenario_waker_unregister_race(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(notify) = arena.alloc_val(CountingNotify(AtomicU32::new(0))) else {
            return Err("alloc notify failed");
        };
        let Ok(mut table) = ExploreWakerTable::new_in(arena, 4, Some(notify)) else {
            return Err("ExploreWakerTable::new_in failed");
        };
        table.bind_task_slot(0, 1);
        let Some(w0) = table.clone_waker(0) else {
            return Err("clone w0 failed");
        };

        scope.run(|s| {
            s.spawn(0, move || {
                table.unregister();
                Ok(())
            });
            s.spawn(1, move || {
                #[allow(clippy::redundant_clone)]
                let w_clone = w0.clone();
                w_clone.wake_by_ref();
                Ok(())
            });
        })?;
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("waker_unregister_race_sc", MemoryModel::SeqCst),
        &["unregister", "waker"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::dpor("waker_unregister_race_rc11", MemoryModel::Rc11),
        &["unregister", "waker"],
        replay,
        filter,
        run,
    );
}

// ============================================================================
// Scenario 4: SmpMesh Shutdown Racing with Send, Recv, and park_on_futex
// ============================================================================

fn scenario_smp_shutdown_race(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(mesh) = SmpMesh::<u64>::new_in(arena, 2, 2) else {
            return Err("SmpMesh::new_in failed");
        };
        let Some(ep0) = mesh.claim_endpoint(ShardId::new(0)) else {
            return Err("claim 0 failed");
        };
        let Some(ep1) = mesh.claim_endpoint(ShardId::new(1)) else {
            return Err("claim 1 failed");
        };
        let mesh_ref = &mesh;

        scope.run(|s| {
            s.spawn(0, move || {
                let _ = ep0.local().try_send(ShardId::new(1), 42);
                Ok(())
            });
            s.spawn(1, move || {
                let loc = ep1.local();
                while !loc.mesh().is_shutdown_requested() {
                    let _ = loc.poll_inbound_waiters();
                    let _ = loc.drain_from(ShardId::new(0), 4, |_| {});
                    if !loc.mesh().is_shutdown_requested() {
                        ep1.park_on_futex(None);
                    }
                }
                Ok(())
            });
            s.spawn(2, move || {
                mesh_ref.request_shutdown();
                Ok(())
            });
        })?;
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("smp_shutdown_race_sc", MemoryModel::SeqCst).with_max_schedules(15_000),
        &["sender", "receiver", "shutdown"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::preemption_bounded("smp_shutdown_race_rc11", MemoryModel::Rc11, 2),
        &["sender", "receiver", "shutdown"],
        replay,
        filter,
        run,
    );
}

// ============================================================================
// Scenario 5: IoPool / ForeignIoBuf Cross-Shard Return & Reap
// ============================================================================

fn scenario_iopool_foreign_return(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(pool) = IoPool::new_in(arena, IoPoolConfig::page_4k(2, 4096)) else {
            return Err("IoPool::new_in failed");
        };
        let mut bufs = [None, None];
        if pool.try_acquire_batch(&mut bufs).is_err() {
            return Err("try_acquire_batch failed");
        }
        let Some(b0) = bufs[0].take() else {
            return Err("acquire b0 failed");
        };
        let Some(b1) = bufs[1].take() else {
            return Err("acquire b1 failed");
        };
        let f0 = b0.into_foreign(ShardId::new(0));
        let f1 = b1.into_foreign(ShardId::new(0));
        let done0 = AtomicBool::new(false);
        let done1 = AtomicBool::new(false);
        let (d0_ref, d1_ref) = (&done0, &done1);

        scope.run(|s| {
            s.spawn(0, move || {
                drop(f0);
                d0_ref.store(true, Ordering::Release);
                Ok(())
            });
            s.spawn(1, move || {
                drop(f1);
                d1_ref.store(true, Ordering::Release);
                Ok(())
            });
        })?;

        let _ = pool.reap_foreign();
        if pool.available() != pool.capacity() {
            return Err("IoPool leaked ForeignIoBuf slot after concurrent drops");
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("iopool_foreign_return_sc", MemoryModel::SeqCst),
        &["foreign-0", "foreign-1"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::dpor("iopool_foreign_return_rc11", MemoryModel::Rc11),
        &["foreign-0", "foreign-1"],
        replay,
        filter,
        run,
    );
}

fn scenario_waker_full_drain_and_aba(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(notify) = arena.alloc_val(CountingNotify(AtomicU32::new(0))) else {
            return Err("alloc notify failed");
        };
        let Ok(table) = ExploreWakerTable::new_in(arena, 4, Some(notify)) else {
            return Err("ExploreWakerTable::new_in failed");
        };
        table.bind_task_slot(0, 1);
        let Some(stale_waker) = table.clone_waker(0) else {
            return Err("clone stale_waker failed");
        };
        // Rebind slot 0 to generation 3 so `stale_waker` MUST NOT wake the new task!
        table.clear_task_slot(0);
        table.bind_task_slot(0, 3);
        let Some(live_waker) = table.clone_waker(0) else {
            return Err("clone live_waker failed");
        };

        let drained = AtomicU32::new(0);
        let (t_ref, d_ref) = (&table, &drained);

        scope.run(|s| {
            s.spawn(0, move || {
                stale_waker.wake_by_ref();
                Ok(())
            });
            s.spawn(1, move || {
                live_waker.wake_by_ref();
                Ok(())
            });
            s.spawn(2, move || {
                let mut out = [0u32; 4];
                let n = u32::try_from(t_ref.drain_woken_batch(&mut out)).unwrap_or(0);
                let _ = d_ref.fetch_add(n, Ordering::Relaxed);
                Ok(())
            });
        })?;

        let mut out = [0u32; 4];
        let rem = u32::try_from(table.drain_woken_batch(&mut out)).unwrap_or(0);
        let total = drained.load(Ordering::Relaxed) + rem;
        if total != 1 {
            return Err("WakerTable ABA/full-drain expected exactly 1 live wakeup");
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("waker_full_drain_aba_sc", MemoryModel::SeqCst),
        &["stale-wake", "live-wake", "drainer"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::preemption_bounded("waker_full_drain_aba_rc11", MemoryModel::Rc11, 2),
        &["stale-wake", "live-wake", "drainer"],
        replay,
        filter,
        run,
    );
}

fn scenario_wait_barrier_abort(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |_arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let barrier = WaitBarrier::new(3);
        let b_ref = &barrier;
        scope.run(|s| {
            s.spawn(0, move || {
                let _ = b_ref.wait();
                Ok(())
            });
            s.spawn(1, move || {
                let _ = b_ref.wait();
                Ok(())
            });
            s.spawn(2, move || {
                b_ref.arrive_aborted(1);
                Ok(())
            });
        })?;
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("wait_barrier_abort_sc", MemoryModel::SeqCst),
        &["waiter-0", "waiter-1", "aborter"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::preemption_bounded("wait_barrier_abort_rc11", MemoryModel::Rc11, 2)
            .with_max_schedules(15_000),
        &["waiter-0", "waiter-1", "aborter"],
        replay,
        filter,
        run,
    );
}

// ============================================================================
// Scenario 6: WaitBarrier Multi-Generation Reuse & arrive_aborted
// ============================================================================

fn scenario_wait_barrier(scratch: &mut Scratch<'_>, replay: Option<&[u8]>, filter: Option<&[u8]>) {
    let run = |_arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let barrier = WaitBarrier::new(3);
        let leaders_g0 = AtomicU32::new(0);
        let leaders_g1 = AtomicU32::new(0);
        let (b_ref, l0_ref, l1_ref) = (&barrier, &leaders_g0, &leaders_g1);

        scope.run(|s| {
            for tid in 0..3 {
                s.spawn(tid, move || {
                    if b_ref.wait() {
                        let _ = l0_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    if b_ref.wait() {
                        let _ = l1_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                });
            }
        })?;

        if leaders_g0.load(Ordering::Relaxed) != 1 || leaders_g1.load(Ordering::Relaxed) != 1 {
            return Err("WaitBarrier did not elect exactly 1 leader per generation");
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::dpor("wait_barrier_2gen_sc", MemoryModel::SeqCst).with_max_schedules(15_000),
        &["party-0", "party-1", "party-2"],
        replay,
        filter,
        run,
    );
    run_expect_pass(
        scratch,
        ConcurConfig::preemption_bounded("wait_barrier_2gen_rc11", MemoryModel::Rc11, 2)
            .with_max_schedules(15_000),
        &["party-0", "party-1", "party-2"],
        replay,
        filter,
        run,
    );
}

// ============================================================================
// Scenario 7: PCT Multi-Shard SmpMesh Stress (4 shards under RC11)
// ============================================================================

fn scenario_smp_4shard_pct(
    scratch: &mut Scratch<'_>,
    replay: Option<&[u8]>,
    filter: Option<&[u8]>,
) {
    let run = |arena: &mut carbyne_alloc::Arena<'_>,
               scope: &mut carbyne_sim::ConcurScope<'_>|
     -> Result<(), &'static str> {
        let Ok(mesh) = SmpMesh::<u64>::new_in(arena, 4, 2) else {
            return Err("SmpMesh::new_in failed");
        };
        let total_rx = AtomicU32::new(0);
        let rx_ref = &total_rx;
        let ep0 = mesh.claim_endpoint(ShardId::new(0)).ok_or("claim 0")?;
        let ep1 = mesh.claim_endpoint(ShardId::new(1)).ok_or("claim 1")?;
        let ep2 = mesh.claim_endpoint(ShardId::new(2)).ok_or("claim 2")?;
        let ep3 = mesh.claim_endpoint(ShardId::new(3)).ok_or("claim 3")?;

        let worker =
            |ep: carbyne_runtime::sync::smp::SmpEndpoint<'_, '_, u64>| -> Result<(), &'static str> {
                let loc = ep.local();
                let me = ep.shard_id().as_u16();
                let next = ShardId::new((me + 1) % 4);
                let prev = ShardId::new((me + 3) % 4);
                let mut sent = 0u32;
                let mut got = 0u32;
                while sent < 2 || got < 2 {
                    if sent < 2
                        && loc
                            .try_send(next, u64::from(me) * 10 + u64::from(sent))
                            .is_ok()
                    {
                        sent += 1;
                    }
                    let drained = u32::try_from(loc.drain_from(prev, 2, |_| {})).unwrap_or(0);
                    got += drained;
                    if drained == 0 && got < 2 {
                        carbyne_sys::sync::atomic::spin_loop();
                    }
                }
                let _ = rx_ref.fetch_add(got, Ordering::Relaxed);
                Ok(())
            };

        scope.run(|s| {
            s.spawn(0, move || worker(ep0));
            s.spawn(1, move || worker(ep1));
            s.spawn(2, move || worker(ep2));
            s.spawn(3, move || worker(ep3));
        })?;

        if total_rx.load(Ordering::Relaxed) != 8 {
            return Err("4-shard ring ping-pong lost messages");
        }
        Ok(())
    };

    run_expect_pass(
        scratch,
        ConcurConfig::pct(
            "smp_4shard_ring_pct_rc11",
            MemoryModel::Rc11,
            0x5EED_2026,
            64,
            3,
        ),
        &["shard-0", "shard-1", "shard-2", "shard-3"],
        replay,
        filter,
        run,
    );
}

fn suite_main(args: ProcessArgs) -> i32 {
    let mut w = StdoutWriter;
    let _ = writeln!(
        w,
        "carbyne explore_suite (SC Source-DPOR + RC11 Weak Memory + PCT)"
    );

    let mut replay_env = args.env(b"CARBYNE_EXPLORE_REPLAY");
    let mut filter_env = args.env(b"CARBYNE_EXPLORE_FILTER");
    for arg in args.args() {
        if let Some(v) = arg.strip_prefix(b"--replay=") {
            replay_env = Some(v);
        } else if let Some(v) = arg.strip_prefix(b"--filter=") {
            filter_env = Some(v);
        }
    }

    let Ok(mut mem) = MemoryMap::new(4 * 1024 * 1024, &args) else {
        fail_msg(1, "MemoryMap failed");
    };
    let mut arena = mem.arena();
    let Ok(mut scratch) = arena.carve_scratch(3 * 1024 * 1024, Align::PAGE_4K) else {
        fail_msg(1, "carve_scratch failed");
    };

    if filter_env.is_none() && replay_env.is_none() {
        selftest_sc_race_and_replay(&mut scratch);
        selftest_rc11_weak_dekker_and_mp(&mut scratch);
    }

    scenario_smp_dekker_3thread(&mut scratch, replay_env, filter_env);
    scenario_smp_multimsg_fastpath(&mut scratch, replay_env, filter_env);
    scenario_smp_spsc_wraparound(&mut scratch, replay_env, filter_env);
    scenario_waker_partial_drain(&mut scratch, replay_env, filter_env);
    scenario_waker_full_drain_and_aba(&mut scratch, replay_env, filter_env);
    scenario_waker_unregister_race(&mut scratch, replay_env, filter_env);
    scenario_smp_shutdown_race(&mut scratch, replay_env, filter_env);
    scenario_iopool_foreign_return(&mut scratch, replay_env, filter_env);
    scenario_wait_barrier(&mut scratch, replay_env, filter_env);
    scenario_wait_barrier_abort(&mut scratch, replay_env, filter_env);
    scenario_smp_4shard_pct(&mut scratch, replay_env, filter_env);

    let _ = writeln!(w, "explore_suite: ALL SCENARIOS PASSED");
    0
}

carbyne_sys::entry!(suite_main);
