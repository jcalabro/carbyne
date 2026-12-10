# Concurrency exploration

`just explore` runs lock-free runtime code across every thread schedule that can affect the outcome, under both sequential consistency and a weak memory model where loads can return older values allowed by the language. On failure, it prints the sequence of atomic operations that triggered the bug along with a replay string.

## Motivation

Lock-free bugs often depend on a narrow ordering of a few atomic operations. Normal tests only exercise whatever schedule the OS produces, and stress tests cannot prove coverage or replay failures. The explorer takes over scheduling on small scenarios (2–4 threads, tens of atomic operations) and enumerates schedules deterministically.

Most runtime atomics use `Relaxed`, `Acquire`, or `Release` rather than `SeqCst`. Under those orderings, a load may legally return a value another thread has already overwritten. x86 masks almost all of this (it only reorders a store followed by a load to a different address), whereas ARM and compiler optimizations expose much more. The weak memory model forces stale loads intentionally so ordering bugs reproduce on x86.

Out of scope for the explorer:

- **Non-atomic data races:** checked by Miri (`just miri`).
- **IO, time, and fault simulation:** handled by the deterministic simulator (`just sim`).
- **Unwrapped atomics:** only `carbyne_sys::sync::atomic` and `carbyne_sys::os::wait` are intercepted. Direct `core::sync::atomic` usage is invisible to the explorer.

## How it works

### Interception seam

Lock-free runtime code uses the wrappers in `carbyne_sys::sync::atomic` and blocks through `carbyne_sys::os::wait` (futex wait/wake) instead of `core::sync::atomic`. Without the `explore` Cargo feature, these wrappers are inlined pass-throughs with the same layout as the `core` types. With `explore` enabled, each operation checks for an active handler:

```text
 runtime code               carbyne-sys (feature = "explore")           carbyne-sim
 ------------               ---------------------------------           -----------
 tail.store(1, Release) --> AtomicU32::store
                              no handler: the real atomic store
                              handler:    ExploreHandler::begin  -----> schedule point:
                                                                        park this thread until
                                                                        it is chosen to run
                                          plain read + plain write
                                          ExploreHandler::store  -----> record the step,
                                                                        update the memory model
```

`fence`, `spin_loop`, `wait_on_u32`, `wake_one`, and `wake_all` follow the same path. The handler is only installed while scenario threads execute, leaving production builds and normal tests unaffected.

### Execution model

A scenario initializes shared state, gives the explorer one closure per thread, and checks post-conditions afterward. Thread bodies run on real OS threads from a small pool, serialized so only one thread runs at a time. Every hooked operation is a schedule point: the thread reports its pending operation and parks, the explorer picks which runnable thread goes next, and that thread executes one step.

```text
 explorer   pick t0        pick t1         pick t1        pick t0
 t0         [load flag]    parked          parked         [wait: blocks]
 t1         parked         [store flag]    [wake: 0]      finished
```

Because execution is single-stepped and deterministic, the list of choices made by the explorer uniquely identifies a run and serves as its replay string.

### Schedule search

The explorer reruns the scenario from the beginning, changing one choice at a time until no untried choices remain. Enumerating every interleaving does not scale beyond trivial programs, so the default strategy is dynamic partial-order reduction (DPOR, Flanagan & Godefroid 2005). Two steps are *dependent* if swapping them can change the outcome (for example, two accesses to the same atomic where at least one writes, or a wait and wake on the same word). DPOR only backtracks to reorder dependent steps.

```text
 t0: store x          t0: store x
 t1: store y          t1: load  x

 independent          dependent
 1 execution          2 executions: t0 first, then t1 first
```

To guard against bugs in DPOR that could silently miss schedules, `just explore` cross-checks DPOR against exhaustive DFS on random programs on every run.

| Strategy | Behavior | Typical use |
| --- | --- | --- |
| `Dpor` | Every schedule that can change the outcome | Exhaustive scenarios |
| `Dfs` | Every schedule, optionally capped by preemption count | Cross-checking DPOR; finding shorter failing traces |
| `Pct` | Fixed number of seeded random schedules | Scenarios too large to exhaust |
| `Replay` | Single execution from a replay string | Reproducing a failure |

### Weak memory

Each scenario runs under two memory models:

- **SeqCst** (`/sc`): every load returns the latest store regardless of requested ordering. Fast; catches interleaving bugs.
- **Weak** (`/weak`): retains the store history for each atomic. A load may return any store not excluded by the memory model, adding a search branch per legal value.

```text
 x:   0 (initial)  <--  1 (t0, step 3)  <--  2 (t0, step 7)     newest

 t1: x.load(Relaxed)   may return 0, 1 or 2
 t1: x.load(Relaxed)   again: never older than what t1 saw last time
```

A store drops out of a thread's readable set once the thread is ordered after a newer store (by reading a newer value, synchronizing with a `Release` store made after it, or via `SeqCst` ordering). This implements the store-buffer semantics from Lidbury & Donaldson (2017), matching Miri:

- **No false positives:** the model never returns a value forbidden by the language, so `/weak` failures are real bugs.
- **Not complete:** a load never observes a store that happens later in the schedule, so passing `/weak` does not cover every legal weak-memory behavior.

Read-modify-write operations (`swap`, `fetch_add`, `compare_exchange`) and the value check inside futex wait always see the newest value.

### Waits, wakes, and spin loops

- `wait` blocks when the word holds the expected value until a `wake` on the same address. `wake_one` with multiple waiters is a branch point; each waiter is tried.
- If no thread is runnable and at least one is blocked, the run fails as a deadlock.
- A timed wait never deadlocks; it times out only when no other thread can run.
- `spin_loop()` marks a busy-wait. The explorer does not schedule the spinner again until every other runnable thread has taken a step, avoiding infinite spin schedules.

## Running

Agent shells do not load direnv, so prefix commands with `scripts/with-nix-env.sh` as shown below. Inside the Nix dev shell, drop the prefix.

Run the full suite (lints, explorer self-tests, runtime scenarios, Miri over the explorer; ~3 minutes):

```sh
bash ./scripts/with-nix-env.sh default just just explore
```

Run a subset of scenarios matching a `name/model` substring:

```sh
CARBYNE_EXPLORE_FILTER=waker_partial_drain \
  bash ./scripts/with-nix-env.sh default mold cargo test --profile fast-opt \
  -p carbyne-sim --features explore --test explore_suite \
  --target x86_64-unknown-linux-gnu -- --nocapture
```

`CARBYNE_EXPLORE_FILTER=/sc` runs every scenario under SeqCst only (a few seconds), which is useful for fast iteration since `/weak` accounts for most of the runtime.

A passing run prints one line per scenario and model:

```text
carbyne explore_suite
  ok waker_partial_drain/sc   DPOR   executions=7 longest=18 stale_reads=0 ms=0
  ok waker_partial_drain/weak DPOR   executions=11 longest=18 stale_reads=4 ms=0
  ...
  ok smp_ring_of_four/weak PCT    executions=2000 longest=102 stale_reads=2764 ms=77
explore_suite: ok (N runs)
```

`executions` is the schedule count, `longest` is the max step count, and `stale_reads` counts loads that returned an older value. A `DPOR` line confirms exhaustive search (the suite fails if DPOR hits a cap); a `PCT` line indicates random sampling.

To replay a failure, copy both environment variables from the report. `CARBYNE_EXPLORE_FILTER` must match a single `name/model`:

```sh
CARBYNE_EXPLORE_FILTER=smp_sleep_wake/weak \
CARBYNE_EXPLORE_REPLAY=1,1,1,1,1,1,1,0,0,0,0,0,1 \
  bash ./scripts/with-nix-env.sh default mold cargo test --profile fast-opt \
  -p carbyne-sim --features explore --test explore_suite \
  --target x86_64-unknown-linux-gnu -- --nocapture
```

To inspect sample fatal reports directly, `explore_model_suite` includes canned cases (`lost-wakeup`, `deadlock`, `livelock`, `branches`, `nondeterminism`, `bad-replay`):

```sh
bash ./scripts/with-nix-env.sh default mold cargo test --profile fast-opt \
  -p carbyne-sim --features explore --test explore_model_suite \
  --target x86_64-unknown-linux-gnu -- --fatal=lost-wakeup
```

Cargo will report a test failure because these cases intentionally exit with a fatal report.

## Writing a scenario

Scenarios live in `crates/carbyne-sim/tests/explore_suite.rs`. Example verifying that a barrier releases waiters when the third participant aborts:

```rust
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
```

The closure runs once per execution: setup, one `exec.run` call with one body per named thread, and an optional post-check. Return `Err("...")` from a thread body or the post-check to report a broken invariant. Unreleased waiters are caught automatically as deadlocks.

Guidelines:

- **Keep it small.** Schedule counts grow rapidly with threads and dependent steps. Aim for 2–3 threads and minimal parameters (e.g., a capacity-2 ring to force wraparound).
- **Be deterministic.** Identical choices must produce identical executions. Do not read clocks, RNGs, or branch on pointer addresses. Allocate shared state inside the closure from the provided arena so nothing carries across runs.
- **Use the wrappers.** Only `carbyne_sys::sync::atomic` and `carbyne_sys::os::wait` are scheduled.
- **Call `spin_loop()` in spin waits.** Polling an atomic without it is reported as a livelock.
- **Setup and post-checks are single-threaded.** Only the bodies passed to `exec.run` are interleaved.
- **Prefer `suite.exhaustive`.** Use `suite.sampled` (fixed PCT sample under weak memory) only when exhaustive search is too large to finish.

## Failures

Failures fall into four categories. Broken invariants print to stdout and exit with status 1. Deadlocks, step limits, and fatal explorer errors leave blocked threads behind, so they print to stderr and exit the process with status 101.

### Reading a trace

```text
explore: scenario `smp_sleep_wake` failed (preemption-bounded DFS, weak memory)
  reason: final check reported: the receiver parked with a message in flight and no wakeup
  execution: 20
  replay: CARBYNE_EXPLORE_REPLAY=1,1,1,1,1,1,1,0,0,0,0,0,1
      ...
     10  sender     fetch_or(SeqCst) 0x7f7454b2ab80 0x0 -> 0x1  at crates/carbyne-runtime/src/sync/smp.rs:1257:18
     11  sender     load(SeqCst) 0x7f7454b2ab90 = 0x0  at crates/carbyne-runtime/src/sync/smp.rs:737:29
     12  receiver   store(SeqCst) 0x7f7454b2ab90 0x0 -> 0x1  at crates/carbyne-runtime/src/sync/smp.rs:1635:29
     13  receiver   load(Relaxed) 0x7f7454b2ab80 = 0x0 (stale: stored at step 1)  at crates/carbyne-runtime/src/sync/smp.rs:1637:41
  rerun with CARBYNE_EXPLORE_FILTER=smp_sleep_wake/weak and a replay line above
```

Each line shows: step number, thread name, operation and ordering, atomic address (match addresses across lines to see interacting steps), value read (`= v`) or written (`old -> new`), and source location. `(stale: stored at step N)` marks a weak-memory load that returned an older value and identifies the store it read.

On failure, the suite also searches for a failing schedule with at most 0, 1, or 2 preemptions and prints it under `it also fails with at most N preemptions`. Start with that trace when present, since fewer context switches make it easier to follow.

### 1. Broken invariant

```text
  reason: final check reported: the receiver parked with a message in flight and no wakeup
  reason: thread `drainer` reported: ...
```

A thread body or post-check returned `Err`. Walk backward from the end of the trace to the first invalid state transition:

- **Fails under `/weak` only, with a relevant `(stale: ...)` load:** memory ordering is too weak. The example trace above comes from weakening step 13 from `SeqCst` to `Relaxed`: the receiver stores "sleeping" then checks pending senders, while the sender stores "pending" then checks whether the receiver is sleeping. Guaranteeing at least one thread sees the other's store requires `SeqCst` on all four operations. With `Relaxed`, the receiver reads the step-1 value and misses step 10. General rule: publishing data for a reader requires `Release`/`Acquire`; Dekker-style store-then-load across two flags requires `SeqCst` on all four operations.
- **Fails under `/sc` as well:** an interleaving bug. Look for a window between a check and its dependent action where another thread intervenes. Typical fixes are combining check-and-act into one atomic RMW (`compare_exchange`, `swap`, `fetch_or`) or re-checking after publishing.
- **Wrong assertion:** the post-check assumes a condition that does not hold across all valid schedules. Update the check.

After fixing, rerun the full scenario under both models. Old replay strings become invalid once the code's step sequence changes.

### 2. Deadlock

```text
explore: scenario `fatal` failed (DPOR, SeqCst)
  reason: deadlock, nothing can wake: `t0`
  execution: 2
  replay: CARBYNE_EXPLORE_REPLAY=0,1,1
      1  t0   load(SeqCst) 0x7fff3894f56c = 0x0  at ...
      2  t1   store(SeqCst) 0x7fff3894f56c 0x0 -> 0x1  at ...
      3  t1   wake 0x7fff3894f570 woke 0  at ...
      4  t0   wait 0x7fff3894f570 blocks, value is 0x0  at ...
```

Every unfinished thread is blocked in `wait` with nothing left to wake it.

Usually this is a lost wakeup: `woke 0` followed by `blocks`. Above, `t0` checked the condition at step 1, `t1` updated it and woke at steps 2–3, and `t0` then blocked based on the stale read.

To close the window with futex, the waker must modify the *same word* the waiter sleeps on before calling `wake`, and the waiter must pass the value it observed as the expected value so the kernel refuses to block if the word changed. Above, the condition is at `...56c` while the wait is on `...570`, which `t1` never modifies.

If no `wake` appears in the trace, either the code under test is missing a wake or the scenario forgot the waking thread.

Timed waits cannot deadlock, so a lost wakeup behind one appears as `wait ... timed out` in a passing run. If a timeout is a bug, return `Err` from the thread body when it happens.

### 3. Step limit

```text
explore: scenario `fatal` failed (DPOR, SeqCst)
  reason: step limit reached after 1998 steps (livelock, or raise max_steps)
  ... 1742 earlier steps not shown
   1795  t0   load(Relaxed) 0x7fff3c86462c = 0x0  at ...
   1796  t0   spin_loop  at ...
   1797  t0   load(Relaxed) 0x7fff3c86462c = 0x0  at ...
```

An execution exceeded `max_steps` (default 2,000). Check the tail of the trace for a cycle:

- **Wait loop missing `spin_loop()`:** repeated loads with no `spin_loop` entries between them, starving other threads. Add `spin_loop()` to the poll loop.
- **Livelock:** `spin_loop` is called and other threads ran, but the exit condition never became true.
- **Long scenario:** no cycle in the trace. Shrink the scenario or raise `Config::max_steps` (max 30,000).

### 4. Explorer errors

Printed as a single line, ``explore: scenario `name`: message``, indicating a scenario, config, or CLI problem:

| Message | Cause and fix |
| --- | --- |
| `the scenario is not deterministic: the same choices led to a different execution` | Something other than the schedule varied between runs (time, randomness, pointer addresses used as values, or state persisting across executions). Remove it. |
| `an execution has more choice points than max_branches` | Scenario exceeds budget. Shrink it or raise `Config::max_branches` (the suite sets 4,096 in `Suite::run`). |
| `an execution touches more atomics than max_addrs` | Raise `Config::max_addrs` (default 128) or shrink the scenario. |
| `the store history is full; values are being changed behind the explorer` | An atomic's memory is being modified outside the wrappers. Find the direct write. |
| `the replay names a thread that cannot run at that point`, `the replay picks an alternative that does not exist`, `the replay has more choices than the execution made`, `the execution makes more choices than the replay has` | Replay string does not match this scenario, model, or code version. Verify `CARBYNE_EXPLORE_FILTER=name/model`, or rerun without a replay if the code changed. |
| `Execution::run was called twice`, `Execution::run needs one body per configured thread`, `the scenario returned without calling Execution::run` | Malformed scenario closure. Call `exec.run` once with one body per thread name. |
| `reason: a scenario needs between 1 and 8 threads`, `reason: the arena is too small for the explorer's state`, and similar | Explorer failed to start (printed as a normal failure report without a trace). Fix `Config` or provide a larger arena. |
| `explorer bug: ...` | Bug in the explorer itself. Save the replay string and fix the explorer. |

Suite-level errors print `FAIL: message` and exit with status 1:

- `an exhaustive scenario stopped early`: DPOR hit a cap before exhausting the search space. Shrink the scenario or switch it to `sampled`.
- `the filter matches no scenario`: check `CARBYNE_EXPLORE_FILTER`.
- `CARBYNE_EXPLORE_REPLAY needs CARBYNE_EXPLORE_FILTER=name/model`: replay requires a single `name/model` target.

### Explorer self-test failures

`explore_model_suite` tests the explorer itself. Fix failures here before trusting runtime scenario results:

- `FAIL: litmus outcome set`: a litmus test with a known set of legal outcomes produced a different set. Missing outcomes hide bugs; extra outcomes cause false positives.
- `FAIL: DPOR missed or invented an outcome`: DPOR and exhaustive DFS disagreed on a random program. Rerun the named program with `--program=N`, or test more programs with `--programs=N` (default 150).
- Failure in `scripts/verify_explore_fatal.py`: exit status or output format of a fatal report in sections 2–4 changed.

## Limits

- Hard caps of 8 threads per scenario and 30,000 steps per execution. Practical exhaustive scenarios are much smaller (a few threads and tens of dependent steps).
- Each scenario only covers the paths it exercises; full data-structure coverage requires scenarios for each distinct path.
- The weak memory model does not produce every behavior allowed by the language (see [Weak memory](#weak-memory)).
- Spurious `compare_exchange_weak` failures and spurious futex wakeups are not modeled.
- Direct `core::sync::atomic` usage has no coverage. Remaining uses in the runtime include ID counters, fd slots, kernel-shared io_uring rings, and `kqueue_reactor`. List them with `rg "core::sync::atomic" crates/carbyne-runtime/src | rg Atomic`.
- Only tested on Linux x86-64.

## Where the code lives

| Path | Role |
| --- | --- |
| `crates/carbyne-sys/src/sync/atomic.rs` | Atomic wrappers; route to the handler under `feature = "explore"` |
| `crates/carbyne-sys/src/sync/explore.rs` | `ExploreHandler` trait, `with_handler`, `ExploreCell` |
| `crates/carbyne-sys/src/os/wait.rs` | Futex wait and wake, hooked the same way |
| `crates/carbyne-runtime/src/thread/pool.rs` | Worker threads reused across executions |
| `crates/carbyne-sim/src/concur/mod.rs` | Engine: scheduling, `explore`, `Config`, `Strategy` |
| `crates/carbyne-sim/src/concur/dpor.rs` | Partial-order reduction |
| `crates/carbyne-sim/src/concur/memory.rs` | Weak memory model |
| `crates/carbyne-sim/src/concur/path.rs` | Choice list and depth-first walk |
| `crates/carbyne-sim/src/concur/report.rs` | `Failure` and its printed form |
| `crates/carbyne-sim/tests/explore_suite.rs` | Scenarios over runtime code |
| `crates/carbyne-sim/tests/explore_model_suite.rs` | Tests of the explorer itself |
| `scripts/verify_explore_fatal.py` | Checks the reports that end the process |
