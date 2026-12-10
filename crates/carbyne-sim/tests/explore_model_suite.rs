#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Tests of the concurrency explorer itself: litmus tests with exact outcome sets, DPOR
//! checked against exhaustive search on random programs, failure reports and replay.
//!
//! `--fatal=NAME` runs one scenario that must end the process with a report
//! (`scripts/verify_explore_fatal.py` drives those).

use core::fmt::{self, Write as _};
use core::sync::atomic::AtomicU32 as CoreAtomicU32;
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst};

use carbyne_alloc::{Align, MemoryMap, Scratch};
use carbyne_sim::{
    Config, Execution, Failure, FailureKind, MemoryModel, Strategy, Summary, explore, parse_replay,
};
use carbyne_sys::os::wait::{wait_on_u32, wake_all, wake_one};
use carbyne_sys::sync::atomic::{AtomicU32, Ordering, fence, spin_loop};
use carbyne_sys::{ErrorKind, ProcessArgs};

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

fn check(ok: bool, what: &str) {
    if !ok {
        fail(what);
    }
}

fn fail_with(what: &str, failure: &Failure<'_>) -> ! {
    let _ = write!(Stdout, "{failure}");
    fail(what)
}

const NAMES: [&str; 4] = ["t0", "t1", "t2", "t3"];
const DFS: Strategy<'static> = Strategy::Dfs {
    max_preemptions: None,
};
const MODELS: [MemoryModel; 2] = [MemoryModel::SeqCst, MemoryModel::Weak];

/// Sorted set of outcome codes.
struct Outcomes {
    values: [u64; 2048],
    len: usize,
}

impl Outcomes {
    const fn new() -> Self {
        Self {
            values: [0; 2048],
            len: 0,
        }
    }

    fn add(&mut self, value: u64) {
        if let Err(at) = self.values[..self.len].binary_search(&value) {
            check(self.len < self.values.len(), "too many distinct outcomes");
            self.values.copy_within(at..self.len, at + 1);
            self.values[at] = value;
            self.len += 1;
        }
    }

    fn as_slice(&self) -> &[u64] {
        &self.values[..self.len]
    }
}

/// Explores `scenario` to exhaustion and collects the outcome code of every execution.
fn outcomes<F>(
    scratch: &mut Scratch<'_>,
    name: &'static str,
    threads: usize,
    model: MemoryModel,
    strategy: Strategy<'_>,
    seen: &mut Outcomes,
    mut scenario: F,
) -> Summary
where
    F: FnMut(&mut Execution<'_>) -> Result<u64, &'static str>,
{
    let mut arena = scratch.scope();
    let config = Config::new(name, &NAMES[..threads], model, strategy);
    let result = explore(&mut arena, &config, |_, exec| {
        seen.add(scenario(exec)?);
        Ok(())
    });
    match result {
        Ok(summary) => {
            check(summary.exhausted, "exploration did not exhaust");
            summary
        }
        Err(failure) => fail_with(name, &failure),
    }
}

/// Requires that DPOR and exhaustive search both see exactly the `expected` outcomes.
fn litmus<F>(
    scratch: &mut Scratch<'_>,
    name: &'static str,
    threads: usize,
    model: MemoryModel,
    expected: &[u64],
    mut scenario: F,
) where
    F: FnMut(&mut Execution<'_>) -> Result<u64, &'static str>,
{
    for strategy in [Strategy::Dpor, DFS] {
        let mut seen = Outcomes::new();
        let summary = outcomes(
            scratch,
            name,
            threads,
            model,
            strategy,
            &mut seen,
            &mut scenario,
        );
        if seen.as_slice() != expected {
            let _ = writeln!(
                Stdout,
                "{name} ({}, {}): saw {:?}, expected {expected:?}",
                strategy.name(),
                model.name(),
                seen.as_slice()
            );
            fail("litmus outcome set");
        }
        let _ = writeln!(
            Stdout,
            "  ok {name:<28} {:<11} {:<4} executions={}",
            model.name(),
            strategy.name(),
            summary.executions
        );
    }
}

/// Store buffering: each thread stores to its variable, then loads the other one.
fn store_buffering(
    store: Ordering,
    load: Ordering,
    fenced: bool,
) -> impl FnMut(&mut Execution<'_>) -> Result<u64, &'static str> {
    move |exec| {
        let x = AtomicU32::new(0);
        let y = AtomicU32::new(0);
        let (mut a, mut b) = (0, 0);
        exec.run(&mut [
            &mut || {
                x.store(1, store);
                if fenced {
                    fence(SeqCst);
                }
                a = y.load(load);
                Ok(())
            },
            &mut || {
                y.store(1, store);
                if fenced {
                    fence(SeqCst);
                }
                b = x.load(load);
                Ok(())
            },
        ])?;
        Ok(u64::from(a * 10 + b))
    }
}

/// Message passing: the reader may only trust `x` if it synchronized through `y`.
fn message_passing(
    publish: Ordering,
    observe: Ordering,
) -> impl FnMut(&mut Execution<'_>) -> Result<u64, &'static str> {
    move |exec| {
        let x = AtomicU32::new(0);
        let y = AtomicU32::new(0);
        let (mut a, mut b) = (0, 9);
        exec.run(&mut [
            &mut || {
                x.store(1, Relaxed);
                y.store(1, publish);
                Ok(())
            },
            &mut || {
                a = y.load(observe);
                if a == 1 {
                    b = x.load(Relaxed);
                }
                Ok(())
            },
        ])?;
        Ok(u64::from(a * 10 + b))
    }
}

/// One thread's two loads of a variable must not go back in time.
fn coherence(exec: &mut Execution<'_>) -> Result<u64, &'static str> {
    let x = AtomicU32::new(0);
    let (mut a, mut b) = (0, 0);
    exec.run(&mut [
        &mut || {
            x.store(1, Relaxed);
            x.store(2, Relaxed);
            Ok(())
        },
        &mut || {
            a = x.load(Relaxed);
            b = x.load(Relaxed);
            Ok(())
        },
    ])?;
    Ok(u64::from(a * 10 + b))
}

/// A load that happens after another thread's load of a store cannot return an older store.
fn coherence_across_threads(exec: &mut Execution<'_>) -> Result<u64, &'static str> {
    let x = AtomicU32::new(0);
    let y = AtomicU32::new(0);
    let (mut a, mut b) = (0, 9);
    exec.run(&mut [
        &mut || {
            x.store(1, Relaxed);
            Ok(())
        },
        &mut || {
            a = x.load(Relaxed);
            if a == 1 {
                y.store(1, Release);
            }
            Ok(())
        },
        &mut || {
            if y.load(Acquire) == 1 {
                b = x.load(Relaxed);
            }
            Ok(())
        },
    ])?;
    Ok(u64::from(a * 10 + b))
}

/// A failed compare-exchange is a load of the latest value.
fn failed_compare_exchange(exec: &mut Execution<'_>) -> Result<u64, &'static str> {
    let x = AtomicU32::new(0);
    let (mut a, mut b) = (0, 0);
    exec.run(&mut [
        &mut || {
            x.store(1, Relaxed);
            Ok(())
        },
        &mut || {
            let (Ok(found) | Err(found)) = x.compare_exchange(5, 6, Relaxed, Relaxed);
            a = found;
            b = x.load(Relaxed);
            Ok(())
        },
    ])?;
    Ok(u64::from(a * 10 + b))
}

/// A read-modify-write continues a release sequence; a plain store (`plain`) breaks it.
fn release_sequence(plain: bool) -> impl FnMut(&mut Execution<'_>) -> Result<u64, &'static str> {
    move |exec| {
        let data = AtomicU32::new(0);
        let flag = AtomicU32::new(0);
        let (mut a, mut b) = (0, 9);
        exec.run(&mut [
            &mut || {
                data.store(1, Relaxed);
                flag.store(1, Release);
                Ok(())
            },
            &mut || {
                if plain {
                    if flag.load(Relaxed) == 1 {
                        flag.store(2, Relaxed);
                    }
                } else {
                    let _ = flag.fetch_add(1, Relaxed);
                }
                Ok(())
            },
            &mut || {
                a = flag.load(Acquire);
                if a == 2 {
                    b = data.load(Relaxed);
                }
                Ok(())
            },
        ])?;
        Ok(u64::from(a * 10 + b))
    }
}

/// Independent reads of independent writes: two readers must agree on the order of two
/// `SeqCst` stores only if they read with `SeqCst` too.
fn iriw(load: Ordering) -> impl FnMut(&mut Execution<'_>) -> Result<u64, &'static str> {
    move |exec| {
        let x = AtomicU32::new(0);
        let y = AtomicU32::new(0);
        let (mut first, mut second) = ([0u32; 2], [0u32; 2]);
        exec.run(&mut [
            &mut || {
                x.store(1, SeqCst);
                Ok(())
            },
            &mut || {
                y.store(1, SeqCst);
                Ok(())
            },
            &mut || {
                first = [x.load(load), y.load(load)];
                Ok(())
            },
            &mut || {
                second = [y.load(load), x.load(load)];
                Ok(())
            },
        ])?;
        Ok(u64::from(
            first[0] * 1000 + first[1] * 100 + second[0] * 10 + second[1],
        ))
    }
}

const IRIW_ALL: [u64; 16] = [
    0, 1, 10, 11, 100, 101, 110, 111, 1000, 1001, 1010, 1011, 1100, 1101, 1110, 1111,
];
const IRIW_AGREED: [u64; 15] = [
    0, 1, 10, 11, 100, 101, 110, 111, 1000, 1001, 1011, 1100, 1101, 1110, 1111,
];

fn litmus_ordering(scratch: &mut Scratch<'_>) {
    use MemoryModel::{SeqCst as Sc, Weak};
    let _ = writeln!(Stdout, "litmus tests");

    let sb = store_buffering;
    let all = [0, 1, 10, 11];
    let no_00 = [1, 10, 11];
    litmus(
        scratch,
        "sb relaxed",
        2,
        Sc,
        &no_00,
        sb(Relaxed, Relaxed, false),
    );
    litmus(
        scratch,
        "sb relaxed",
        2,
        Weak,
        &all,
        sb(Relaxed, Relaxed, false),
    );
    litmus(
        scratch,
        "sb release/acquire",
        2,
        Weak,
        &all,
        sb(Release, Acquire, false),
    );
    litmus(
        scratch,
        "sb seqcst store only",
        2,
        Weak,
        &all,
        sb(SeqCst, Relaxed, false),
    );
    litmus(
        scratch,
        "sb seqcst",
        2,
        Weak,
        &no_00,
        sb(SeqCst, SeqCst, false),
    );
    litmus(
        scratch,
        "sb relaxed + fence",
        2,
        Weak,
        &no_00,
        sb(Relaxed, Relaxed, true),
    );
    litmus(
        scratch,
        "sb relaxed + fence",
        2,
        Sc,
        &no_00,
        sb(Relaxed, Relaxed, true),
    );

    let mp = message_passing;
    litmus(
        scratch,
        "mp release/acquire",
        2,
        Weak,
        &[9, 11],
        mp(Release, Acquire),
    );
    litmus(
        scratch,
        "mp relaxed",
        2,
        Weak,
        &[9, 10, 11],
        mp(Relaxed, Relaxed),
    );
    litmus(
        scratch,
        "mp release/relaxed",
        2,
        Weak,
        &[9, 10, 11],
        mp(Release, Relaxed),
    );
    litmus(scratch, "mp relaxed", 2, Sc, &[9, 11], mp(Relaxed, Relaxed));
}

fn litmus_coherence(scratch: &mut Scratch<'_>) {
    use MemoryModel::{SeqCst as Sc, Weak};

    for model in MODELS {
        litmus(
            scratch,
            "coherence",
            2,
            model,
            &[0, 1, 2, 11, 12, 22],
            coherence,
        );
        let across = coherence_across_threads;
        litmus(
            scratch,
            "coherence across threads",
            3,
            model,
            &[9, 11, 19],
            across,
        );
        let failed = failed_compare_exchange;
        litmus(
            scratch,
            "failed compare_exchange",
            2,
            model,
            &[0, 1, 11],
            failed,
        );
        litmus(
            scratch,
            "release sequence",
            3,
            model,
            &[9, 19, 21],
            release_sequence(false),
        );
        litmus(scratch, "iriw seqcst", 4, model, &IRIW_AGREED, iriw(SeqCst));
    }
    let broken = "broken release sequence";
    litmus(scratch, broken, 3, Sc, &[9, 19, 21], release_sequence(true));
    litmus(
        scratch,
        broken,
        3,
        Weak,
        &[9, 19, 20, 21],
        release_sequence(true),
    );
    litmus(scratch, "iriw acquire", 4, Sc, &IRIW_AGREED, iriw(Acquire));
    litmus(scratch, "iriw acquire", 4, Weak, &IRIW_ALL, iriw(Acquire));
}

const TIMEOUT: Option<u64> = Some(1_000_000);

/// Code of a wait result: 0 woken or value changed, 1 timed out.
fn wait_code(word: &AtomicU32, expected: u32, timeout: Option<u64>) -> u32 {
    match wait_on_u32(word.as_raw(), expected, timeout) {
        Ok(()) => 0,
        Err(e) if e.kind() == ErrorKind::TimedOut => 1,
        Err(_) => fail("unexpected wait error"),
    }
}

fn wait_tests(scratch: &mut Scratch<'_>) {
    let _ = writeln!(Stdout, "wait, wake and spin");
    for model in MODELS {
        // A correct handshake always finishes.
        litmus(scratch, "wait handshake", 2, model, &[1], |exec| {
            let flag = AtomicU32::new(0);
            exec.run(&mut [
                &mut || {
                    while flag.load(Acquire) == 0 {
                        let _ = wait_on_u32(flag.as_raw(), 0, None);
                    }
                    Ok(())
                },
                &mut || {
                    flag.store(1, Release);
                    let _ = wake_all(flag.as_raw());
                    Ok(())
                },
            ])?;
            Ok(u64::from(flag.load(Relaxed)))
        });

        // A timeout fires only if nothing else can wake the waiter.
        litmus(scratch, "timed wait, woken", 2, model, &[0], |exec| {
            let flag = AtomicU32::new(0);
            let mut code = 0;
            exec.run(&mut [
                &mut || {
                    code = wait_code(&flag, 0, TIMEOUT);
                    Ok(())
                },
                &mut || {
                    flag.store(1, Release);
                    let _ = wake_one(flag.as_raw());
                    Ok(())
                },
            ])?;
            Ok(u64::from(code))
        });
        litmus(
            scratch,
            "timed wait, not woken",
            2,
            model,
            &[0, 1],
            |exec| {
                let flag = AtomicU32::new(0);
                let mut code = 0;
                exec.run(&mut [
                    &mut || {
                        code = wait_code(&flag, 0, TIMEOUT);
                        Ok(())
                    },
                    &mut || {
                        flag.store(1, Release);
                        Ok(())
                    },
                ])?;
                Ok(u64::from(code))
            },
        );

        // `wake_one` may pick either waiter.
        litmus(scratch, "wake_one of two", 3, model, &[1, 10, 11], |exec| {
            let word = AtomicU32::new(0);
            let (mut a, mut b) = (0, 0);
            exec.run(&mut [
                &mut || {
                    a = wait_code(&word, 0, TIMEOUT);
                    Ok(())
                },
                &mut || {
                    b = wait_code(&word, 0, TIMEOUT);
                    Ok(())
                },
                &mut || {
                    let _ = wake_one(word.as_raw());
                    Ok(())
                },
            ])?;
            Ok(u64::from(a * 10 + b))
        });

        // A spin loop ends once the other thread has stored.
        litmus(scratch, "spin until set", 2, model, &[1], |exec| {
            let flag = AtomicU32::new(0);
            exec.run(&mut [
                &mut || {
                    while flag.load(Relaxed) == 0 {
                        spin_loop();
                    }
                    Ok(())
                },
                &mut || {
                    flag.store(1, Relaxed);
                    Ok(())
                },
            ])?;
            Ok(u64::from(flag.load(Relaxed)))
        });
    }
}

const VARS: usize = 2;
const MAX_OPS: usize = 4;

#[derive(Debug, Clone, Copy)]
enum Op {
    Load(usize, Ordering),
    Store(usize, u32, Ordering),
    Add(usize, Ordering),
    CompareExchange(usize, u32, u32, Ordering),
    Fence,
    Spin,
    Wait(usize, u32),
    Wake(usize),
}

#[derive(Clone, Copy)]
struct Program {
    threads: usize,
    ops: usize,
    code: [[Op; MAX_OPS]; 3],
}

const fn next(rng: &mut u64) -> u64 {
    *rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *rng;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[allow(clippy::cast_possible_truncation)]
const fn below(rng: &mut u64, n: u64) -> usize {
    (next(rng) % n) as usize
}

fn random_program(seed: u64) -> Program {
    let mut rng = seed;
    let (threads, ops) = [(2, 4), (3, 2), (3, 3)][below(&mut rng, 3)];
    let mut code = [[Op::Spin; MAX_OPS]; 3];
    for thread in code.iter_mut().take(threads) {
        for op in thread.iter_mut().take(ops) {
            let var = below(&mut rng, VARS as u64);
            #[allow(clippy::cast_possible_truncation)]
            let value = below(&mut rng, 3) as u32;
            let order = [Relaxed, Relaxed, Acquire, SeqCst][below(&mut rng, 4)];
            let store_order = if matches!(order, Acquire) {
                Release
            } else {
                order
            };
            let rmw_order = if matches!(order, Acquire) {
                AcqRel
            } else {
                order
            };
            *op = match below(&mut rng, 16) {
                0..=4 => Op::Load(var, order),
                5..=8 => Op::Store(var, value, store_order),
                9 | 10 => Op::Add(var, rmw_order),
                11 => Op::CompareExchange(var, value, value + 1, rmw_order),
                12 => Op::Fence,
                13 => Op::Spin,
                14 => Op::Wait(var, value),
                _ => Op::Wake(var),
            };
        }
    }
    Program { threads, ops, code }
}

/// Runs one thread of a program and returns a digest of everything it observed.
fn interpret(ops: &[Op], vars: &[AtomicU32; VARS]) -> u64 {
    let mut seen = 0u64;
    for &op in ops {
        let observed = match op {
            Op::Load(var, order) => vars[var].load(order),
            Op::Store(var, value, order) => {
                vars[var].store(value, order);
                0
            }
            Op::Add(var, order) => vars[var].fetch_add(1, order),
            Op::CompareExchange(var, current, new, order) => {
                match vars[var].compare_exchange(current, new, order, Relaxed) {
                    Ok(old) => old,
                    Err(old) => old + 10,
                }
            }
            Op::Fence => {
                fence(SeqCst);
                0
            }
            Op::Spin => {
                spin_loop();
                0
            }
            Op::Wait(var, expected) => wait_code(&vars[var], expected, TIMEOUT),
            Op::Wake(var) => {
                #[allow(clippy::cast_possible_truncation)]
                let woken = wake_all(vars[var].as_raw()).unwrap_or(0) as u32;
                woken
            }
        };
        seen = seen.wrapping_mul(31).wrapping_add(u64::from(observed) + 1);
    }
    seen
}

fn run_program(program: &Program, exec: &mut Execution<'_>) -> Result<u64, &'static str> {
    let vars = [const { AtomicU32::new(0) }; VARS];
    let mut seen = [0u64; 3];
    let [s0, s1, s2] = &mut seen;
    let ops = program.ops;
    let mut t0 = || {
        *s0 = interpret(&program.code[0][..ops], &vars);
        Ok(())
    };
    let mut t1 = || {
        *s1 = interpret(&program.code[1][..ops], &vars);
        Ok(())
    };
    let mut t2 = || {
        *s2 = interpret(&program.code[2][..ops], &vars);
        Ok(())
    };
    if program.threads == 2 {
        exec.run(&mut [&mut t0, &mut t1])?;
    } else {
        exec.run(&mut [&mut t0, &mut t1, &mut t2])?;
    }

    let mut code = 0u64;
    for value in seen {
        code = code.wrapping_mul(1_000_003).wrapping_add(value);
    }
    for var in &vars {
        code = code
            .wrapping_mul(1_000_003)
            .wrapping_add(u64::from(var.load(Relaxed)));
    }
    Ok(code)
}

/// DPOR must reach exactly the outcomes that trying every schedule reaches.
fn differential(scratch: &mut Scratch<'_>, programs: &core::ops::Range<u64>) {
    let _ = writeln!(Stdout, "DPOR against exhaustive search");
    for model in MODELS {
        let (mut dpor_runs, mut dfs_runs) = (0, 0);
        for seed in programs.clone() {
            let program = random_program(seed.wrapping_mul(0x1234_5678_9ABC_DEF1) ^ 0x00C0_FFEE);
            let mut dfs = Outcomes::new();
            let mut dpor = Outcomes::new();
            let threads = program.threads;
            dfs_runs += outcomes(
                scratch,
                "random program",
                threads,
                model,
                DFS,
                &mut dfs,
                |exec| run_program(&program, exec),
            )
            .executions;
            dpor_runs += outcomes(
                scratch,
                "random program",
                threads,
                model,
                Strategy::Dpor,
                &mut dpor,
                |exec| run_program(&program, exec),
            )
            .executions;
            if dfs.as_slice() != dpor.as_slice() {
                let _ = writeln!(
                    Stdout,
                    "program {seed} ({}): exhaustive search saw {} outcomes, DPOR {}",
                    model.name(),
                    dfs.len,
                    dpor.len
                );
                for thread in &program.code[..threads] {
                    let _ = writeln!(Stdout, "  {:?}", &thread[..program.ops]);
                }
                // Show one execution that DPOR never reached.
                let mut arena = scratch.scope();
                let config = Config::new("missed by DPOR", &NAMES[..threads], model, DFS);
                let missed = explore(&mut arena, &config, |_, exec| {
                    let code = run_program(&program, exec)?;
                    if dpor.as_slice().binary_search(&code).is_err() {
                        return Err("DPOR never reached this outcome");
                    }
                    Ok(())
                });
                if let Err(failure) = missed {
                    let _ = write!(Stdout, "{failure}");
                }
                fail("DPOR missed or invented an outcome");
            }
        }
        let _ = writeln!(
            Stdout,
            "  ok {} programs, {:<11} executions: exhaustive={dfs_runs} DPOR={dpor_runs}",
            programs.end - programs.start,
            model.name()
        );
    }
}

/// Two unsynchronized increments; the final check catches the lost update.
fn lost_update(exec: &mut Execution<'_>) -> Result<(), &'static str> {
    let count = AtomicU32::new(0);
    let mut bump = || {
        let value = count.load(Relaxed);
        count.store(value + 1, Relaxed);
        Ok(())
    };
    let mut bump_too = || {
        let value = count.load(Relaxed);
        count.store(value + 1, Relaxed);
        Ok(())
    };
    exec.run(&mut [&mut bump, &mut bump_too])?;
    if count.load(Relaxed) == 2 {
        Ok(())
    } else {
        Err("lost update")
    }
}

struct Text {
    bytes: [u8; 8192],
    len: usize,
}

impl fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.bytes.len() - self.len;
        let take = s.len().min(room);
        self.bytes[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

impl Text {
    fn after(&self, marker: &[u8]) -> Option<&[u8]> {
        let text = &self.bytes[..self.len];
        let at = text.windows(marker.len()).position(|w| w == marker)?;
        let rest = &text[at + marker.len()..];
        let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

/// Every strategy finds the lost update, reports it, and the replay reproduces it exactly.
fn failure_tests(scratch: &mut Scratch<'_>) {
    let _ = writeln!(Stdout, "failures and replay");
    let strategies = [
        Strategy::Dpor,
        DFS,
        Strategy::Dfs {
            max_preemptions: Some(1),
        },
        Strategy::Pct {
            seed: 7,
            executions: 1_000,
            depth: 2,
        },
    ];
    for model in MODELS {
        for strategy in strategies {
            let mut arena = scratch.scope();
            let config = Config::new("lost update", &NAMES[..2], model, strategy);
            let Err(failure) = explore(&mut arena, &config, |_, exec| lost_update(exec)) else {
                fail("the lost update was not found");
            };
            let expected = FailureKind::Invariant {
                message: "lost update",
                thread: None,
            };
            check(failure.kind == expected, "wrong failure kind");
            check(failure.trace.len() == 4, "the trace should have four steps");

            let mut text = Text {
                bytes: [0; 8192],
                len: 0,
            };
            let _ = write!(text, "{failure}");
            check(
                text.after(b"final check reported: ") == Some(b"lost update"),
                "report",
            );
            let Some(line) = text.after(b"CARBYNE_EXPLORE_REPLAY=") else {
                fail("the report has no replay line");
            };
            let mut choices = [0u8; 64];
            let Some(choices) = parse_replay(line, &mut choices) else {
                fail("the replay line does not parse");
            };
            check(
                choices == failure.replay,
                "replay line differs from the failure",
            );

            let replay = Config::new("lost update", &NAMES[..2], model, Strategy::Replay(choices));
            let Err(again) = explore(&mut arena, &replay, |_, exec| lost_update(exec)) else {
                fail("the replay did not fail");
            };
            check(again.kind == expected, "the replay failed differently");
            check(
                again.replay == failure.replay,
                "the replay made other choices",
            );
            check(
                again.trace.len() == failure.trace.len(),
                "the replay ran other steps",
            );
            for (a, b) in again.trace.iter().zip(failure.trace) {
                let same = a.thread == b.thread && a.event == b.event && a.old == b.old;
                check(same, "the replay ran other steps");
            }
            let _ = writeln!(
                Stdout,
                "  ok lost update found and replayed  {:<11} {:<22} execution={}",
                model.name(),
                strategy.name(),
                failure.execution
            );
        }
    }
}

/// An error from a thread names the thread, and the other threads still finish.
fn thread_error_test(scratch: &mut Scratch<'_>) {
    let mut arena = scratch.scope();
    let config = Config::new(
        "thread error",
        &NAMES[..2],
        MemoryModel::SeqCst,
        Strategy::Dpor,
    );
    let x = AtomicU32::new(0);
    let result = explore(&mut arena, &config, |_, exec| {
        exec.run(&mut [
            &mut || {
                x.store(1, Relaxed);
                Ok(())
            },
            &mut || {
                if x.load(Relaxed) == 1 {
                    return Err("saw the store");
                }
                Ok(())
            },
        ])
    });
    let Err(failure) = result else {
        fail("the thread error was not found");
    };
    let expected = FailureKind::Invariant {
        message: "saw the store",
        thread: Some("t1"),
    };
    check(failure.kind == expected, "wrong thread error");
    let _ = writeln!(Stdout, "  ok thread error reported");
}

/// The bounded search really is bounded: with no preemption the lost update cannot happen.
fn bound_tests(scratch: &mut Scratch<'_>) {
    let mut arena = scratch.scope();
    let strategy = Strategy::Dfs {
        max_preemptions: Some(0),
    };
    let config = Config::new("lost update", &NAMES[..2], MemoryModel::SeqCst, strategy);
    match explore(&mut arena, &config, |_, exec| lost_update(exec)) {
        Ok(summary) => check(
            summary.exhausted && summary.executions == 2,
            "no preemption should leave the two orders of the threads",
        ),
        Err(failure) => fail_with("found without a preemption", &failure),
    }

    // A capped search says that it did not exhaust.
    let mut config = Config::new("sb", &NAMES[..2], MemoryModel::Weak, DFS);
    config.max_executions = Some(3);
    let mut scenario = store_buffering(Relaxed, Relaxed, false);
    match explore(&mut arena, &config, |_, exec| scenario(exec).map(|_| ())) {
        Ok(summary) => check(
            !summary.exhausted && summary.executions == 3,
            "a capped search must not claim exhaustion",
        ),
        Err(failure) => fail_with("capped search", &failure),
    }
    let _ = writeln!(Stdout, "  ok preemption bound and execution cap");
}

fn throughput(scratch: &mut Scratch<'_>) {
    let mut seen = Outcomes::new();
    let summary = outcomes(
        scratch,
        "throughput",
        3,
        MemoryModel::SeqCst,
        DFS,
        &mut seen,
        |exec| {
            let x = AtomicU32::new(0);
            let mut t0 = || {
                for _ in 0..3 {
                    let _ = x.fetch_add(1, Relaxed);
                }
                Ok(())
            };
            let mut t1 = || {
                for _ in 0..3 {
                    let _ = x.fetch_add(1, Relaxed);
                }
                Ok(())
            };
            let mut t2 = || {
                for _ in 0..3 {
                    let _ = x.fetch_add(1, Relaxed);
                }
                Ok(())
            };
            exec.run(&mut [&mut t0, &mut t1, &mut t2])?;
            Ok(u64::from(x.load(Relaxed)))
        },
    );
    check(seen.as_slice() == [9], "nine increments");
    check(summary.executions == 1680, "9! / (3! 3! 3!) schedules");
    let per_second = summary.executions * 1_000_000_000 / summary.elapsed_ns.max(1);
    let _ = writeln!(
        Stdout,
        "throughput: {} executions of 9 steps on 3 threads, {per_second} per second",
        summary.executions
    );
}

/// Scenarios that must end the process with a report.
fn fatal(name: &[u8], scratch: &mut Scratch<'_>) -> ! {
    let mut arena = scratch.scope();
    let sc = MemoryModel::SeqCst;
    let mut config = Config::new("fatal", &NAMES[..2], sc, Strategy::Dpor);
    let asleep = AtomicU32::new(0);
    let flag = AtomicU32::new(0);
    let executions = CoreAtomicU32::new(0);

    let result = match name {
        // Nobody ever wakes the two waiters.
        b"deadlock" => explore(&mut arena, &config, |_, exec| {
            exec.run(&mut [
                &mut || {
                    while asleep.load(Acquire) == 0 {
                        let _ = wait_on_u32(asleep.as_raw(), 0, None);
                    }
                    Ok(())
                },
                &mut || {
                    while asleep.load(Acquire) == 0 {
                        let _ = wait_on_u32(asleep.as_raw(), 0, None);
                    }
                    Ok(())
                },
            ])
        }),
        // The waker does not change the word the sleeper waits on, so a wake that comes
        // between the sleeper's check and its wait is lost.
        b"lost-wakeup" => explore(&mut arena, &config, |_, exec| {
            flag.store(0, Relaxed);
            exec.run(&mut [
                &mut || {
                    if flag.load(SeqCst) == 0 {
                        let _ = wait_on_u32(asleep.as_raw(), 0, None);
                    }
                    Ok(())
                },
                &mut || {
                    flag.store(1, SeqCst);
                    let _ = wake_all(asleep.as_raw());
                    Ok(())
                },
            ])
        }),
        b"livelock" => explore(&mut arena, &config, |_, exec| {
            exec.run(&mut [
                &mut || {
                    while flag.load(Relaxed) == 0 {
                        spin_loop();
                    }
                    Ok(())
                },
                &mut || Ok(()),
            ])
        }),
        b"branches" => {
            config.max_branches = 4;
            explore(&mut arena, &config, |_, exec| {
                let mut body = || {
                    for _ in 0..8 {
                        let _ = flag.fetch_add(1, Relaxed);
                    }
                    Ok(())
                };
                let mut same = || {
                    for _ in 0..8 {
                        let _ = flag.fetch_add(1, Relaxed);
                    }
                    Ok(())
                };
                exec.run(&mut [&mut body, &mut same])
            })
        }
        // The second thread only touches the flag in every other execution.
        b"nondeterminism" => explore(&mut arena, &config, |_, exec| {
            let odd = executions.fetch_add(1, Relaxed) % 2 == 1;
            exec.run(&mut [
                &mut || {
                    flag.store(1, Relaxed);
                    flag.store(2, Relaxed);
                    Ok(())
                },
                &mut || {
                    if !odd {
                        let _ = flag.load(Relaxed);
                        let _ = flag.load(Relaxed);
                    }
                    Ok(())
                },
            ])
        }),
        b"bad-replay" => {
            config.strategy = Strategy::Replay(&[7, 7, 7]);
            explore(&mut arena, &config, |_, exec| lost_update(exec))
        }
        _ => fail("unknown --fatal scenario"),
    };
    let _ = result;
    fail("the scenario should have ended the process")
}

fn suite_main(args: ProcessArgs) -> i32 {
    let Ok(mut map) = MemoryMap::new(8 * 1024 * 1024, &args) else {
        fail("MemoryMap failed");
    };
    let mut arena = map.arena();
    let Ok(mut scratch) = arena.carve_scratch(6 * 1024 * 1024, Align::PAGE_4K) else {
        fail("carve_scratch failed");
    };

    let mut programs = 0..150;
    for arg in args.args() {
        if let Some(name) = arg.strip_prefix(b"--fatal=") {
            fatal(name, &mut scratch);
        }
        // `--programs=N` checks DPOR on more random programs, `--program=N` on that one only.
        let number = |text: &[u8]| text.iter().fold(0u64, |n, &d| n * 10 + u64::from(d - b'0'));
        if let Some(count) = arg.strip_prefix(b"--programs=") {
            programs = 0..number(count);
        }
        if let Some(index) = arg.strip_prefix(b"--program=") {
            differential(&mut scratch, &(number(index)..number(index) + 1));
            return 0;
        }
    }

    let _ = writeln!(Stdout, "carbyne explore_model_suite");
    if cfg!(miri) {
        // Enough to cover the unsafe code under the explorer: the hook seam and the pool.
        litmus(
            &mut scratch,
            "sb relaxed",
            2,
            MemoryModel::Weak,
            &[0, 1, 10, 11],
            store_buffering(Relaxed, Relaxed, false),
        );
        litmus(
            &mut scratch,
            "coherence",
            2,
            MemoryModel::Weak,
            &[0, 1, 2, 11, 12, 22],
            coherence,
        );
    } else {
        litmus_ordering(&mut scratch);
        litmus_coherence(&mut scratch);
        wait_tests(&mut scratch);
        differential(&mut scratch, &programs);
        failure_tests(&mut scratch);
        thread_error_test(&mut scratch);
        bound_tests(&mut scratch);
        throughput(&mut scratch);
    }
    let _ = writeln!(Stdout, "explore_model_suite: ok");
    0
}

carbyne_sys::entry!(suite_main);
