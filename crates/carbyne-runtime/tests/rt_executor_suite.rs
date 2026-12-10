#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send)]

use core::cell::Cell;
use core::future::{Future, poll_fn};
use core::marker::PhantomPinned;
use core::mem::{MaybeUninit, size_of};
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use carbyne_io::ArenaIoExt;
use carbyne_io::{
    Completion, CompletionFlags, FileCap, Interest, IoPoolConfig, IoRole, RawIoHandle, ShardId,
    Submission, TcpConn, TcpListenerCap,
};
use carbyne_rand::Seed;
use carbyne_runtime::ArenaRuntimeExt;
use carbyne_runtime::sync::{
    ChannelSendError, Gate, GateGuard, LocalChannel, LocalMutex, LocalMutexGuard, Semaphore,
    SemaphoreAcquire, SemaphorePermit,
};
use carbyne_runtime::{
    __CARBYNE_DEBUG_ROOT, DEBUG_ROOT_MAGIC, DEBUG_ROOT_VERSION, DebugRoot, Either,
    InlineSlabConfig, Log2Hist, SchedGroupConfig, ShardConfig, ShardCtx, ShardDebugHeader,
    ShardExecutor, TaskExecState, TaskHandle, TaskHeader, TaskPool, TaskScope, WaitKind,
    WaitReason, YieldNow, race, shares, with_deadline,
};
use carbyne_sys::{ErrorKind, OsError, ProcessArgs};
use carbyne_time::{Deadline, Duration, Instant};

carbyne_sys::entry!(main);

// ============================================================================
// 1. Compile-Time `!Send` / `!Sync` & `Send` / `Sync` Proofs
// ============================================================================

trait AmbiguousIfSend<A> {
    fn check_not_send() {}
}

impl<T: ?Sized> AmbiguousIfSend<()> for T {}
struct IsSendToken;
impl<T: ?Sized + Send> AmbiguousIfSend<IsSendToken> for T {}

trait AmbiguousIfSync<A> {
    fn check_not_sync() {}
}

impl<T: ?Sized> AmbiguousIfSync<()> for T {}
struct IsSyncToken;
impl<T: ?Sized + Sync> AmbiguousIfSync<IsSyncToken> for T {}

const fn assert_send_sync<T: Send + Sync>() {}

const _: () = {
    let _ = <ShardCtx<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <ShardCtx<'static> as AmbiguousIfSync<_>>::check_not_sync;
    let _ = <ShardExecutor<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <ShardExecutor<'static> as AmbiguousIfSync<_>>::check_not_sync;
    let _ = <TaskHandle<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <TaskScope<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <TaskPool<'static, YieldNow<'static>> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <Semaphore<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <SemaphorePermit<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <Gate<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <GateGuard<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <LocalMutex<'static, u64> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <LocalMutexGuard<'static, u64> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <LocalChannel<'static, u64> as AmbiguousIfSend<_>>::check_not_send;

    assert_send_sync::<DebugRoot>();
    assert_send_sync::<ShardDebugHeader>();
    assert_send_sync::<Log2Hist>();
    assert_send_sync::<TaskHeader>();
    assert_send_sync::<WaitReason>();

    assert!(size_of::<ShardCtx<'static>>() == size_of::<usize>());
    assert!(size_of::<TaskHeader>() == 64);
    assert!(align_of::<TaskHeader>() == 64);
    assert!(size_of::<WaitReason>() == 24);
};

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

struct DropCounter<'a>(&'a Cell<usize>);

impl Drop for DropCounter<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().wrapping_add(1));
    }
}

// ============================================================================
// 2. Self-Referential `!Unpin` Future, Tier Cascade, & `TaskPool` Stress
// ============================================================================

struct SelfRefFuture<'a> {
    buf: [u64; 4],
    self_ptr: *const u64,
    polls: u32,
    ctx: ShardCtx<'a>,
    out: &'a Cell<u64>,
    _pin: PhantomPinned,
}

impl<'a> SelfRefFuture<'a> {
    const fn new(ctx: ShardCtx<'a>, out: &'a Cell<u64>, seed: u64) -> Self {
        Self {
            buf: [seed, seed ^ 0x1111, seed ^ 0x2222, seed ^ 0x3333],
            self_ptr: ptr::null(),
            polls: 0,
            ctx,
            out,
            _pin: PhantomPinned,
        }
    }
}

impl Future for SelfRefFuture<'_> {
    type Output = ();

    #[allow(unsafe_code)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: We never move `SelfRefFuture` out of `this`; we only mutate fields in place.
        let this = unsafe { self.get_unchecked_mut() };
        if this.polls == 0 {
            this.self_ptr = this.buf.as_ptr();
            this.polls = 1;
            let _ = this.ctx.now();
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        let expected_ptr = this.buf.as_ptr();
        if !ptr::eq(this.self_ptr, expected_ptr) {
            this.out.set(u64::MAX);
            return Poll::Ready(());
        }

        if this.polls < 3 {
            this.polls += 1;
            // Read through the self-referential pointer established before `.await`!
            // SAFETY: `self_ptr` points to `this.buf[0]` inside this pinned task slot.
            let v0 = unsafe { ptr::read(this.self_ptr) };
            // SAFETY: `self_ptr.add(2)` is in-bounds of `this.buf` (`len == 4`).
            let p2 = unsafe { this.self_ptr.add(2) };
            // SAFETY: `p2` points to initialized `this.buf[2]` inside this pinned task slot.
            let v2 = unsafe { ptr::read(p2) };
            this.buf[3] = this.buf[3].wrapping_add(v0 ^ v2);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        this.out.set(this.buf[3]);
        Poll::Ready(())
    }
}

async fn make_pool_fut(ctx: ShardCtx<'_>, counter: &Cell<u64>, val: u64) {
    ctx.yield_now().await;
    counter.set(counter.get().wrapping_add(val));
}

fn test_slabs_pinning_and_pool(map: &mut MemoryMap) -> Result<(), i32> {
    let pin_out = Cell::new(0u64);
    let completed_cascade = Cell::new(0usize);
    let drop_probe = Cell::new(0usize);
    let med_sum = Cell::new(0u64);
    let lrg_sum = Cell::new(0u64);
    let pool_counter = Cell::new(0u64);
    let churn = Cell::new(0u64);

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0x5201));
    cfg.max_tasks = 16;

    if cfg!(miri) {
        cfg.max_scopes = 4;
        cfg.max_timers = 8;
        cfg.max_inflight_io = 8;
    }

    cfg.inline_slabs = InlineSlabConfig::new(2, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 10)?;
    let ctx = exec.ctx();
    check(ctx.available_inline_task_slots() == 6, 11)?;

    // 1. Self-referential `!Unpin` future across yields and external `Waker` wakeups.
    let _h = ctx
        .spawn(SelfRefFuture::new(ctx, &pin_out, 0xABCD))
        .map_err(|_| 12)?;
    let (polled, completed) = exec.poll_ready_tasks(16);
    check(polled == 4 && completed == 1, 13)?;
    let expected = (0xABCD ^ 0x3333u64).wrapping_add((0xABCD ^ (0xABCD ^ 0x2222)) * 2);
    check(pin_out.get() == expected, 14)?;
    check(ctx.available_inline_task_slots() == 6, 15)?;

    // 2. Cascade across Small (256B) -> Medium (1KiB) -> Large (4KiB) -> FullError!
    let completed_ref = &completed_cascade;
    let mut handles: [Option<TaskHandle<'_>>; 6] = [const { None }; 6];
    for slot in &mut handles {
        let h = ctx
            .spawn(async move {
                ctx.yield_now().await;
                completed_ref.set(completed_ref.get() + 1);
            })
            .map_err(|_| 16)?;
        *slot = Some(h);
    }

    check(ctx.available_inline_task_slots() == 0, 17)?;
    // 7th spawn must fail cleanly with `FullError` returning the future unharmed.
    {
        let guard = DropCounter(&drop_probe);
        let res = ctx.spawn(async move {
            let _keep = guard;
        });

        check(res.is_err(), 18)?;
    }

    check(drop_probe.get() == 1, 19)?;

    // Also test medium (~512B) and large (~2048B) frame sizes after draining.
    let _ = exec.poll_ready_tasks(32);
    check(completed_cascade.get() == 6, 20)?;
    check(ctx.available_inline_task_slots() == 6, 21)?;

    let med_ref = &med_sum;
    let _hm = ctx
        .spawn(async move {
            let mut arr = [7u64; 64]; // 512 bytes -> Medium tier
            ctx.yield_now().await;
            arr[63] = 99;
            med_ref.set(arr[0] + arr[63]);
        })
        .map_err(|_| 22)?;
    let lrg_ref = &lrg_sum;
    let _hl = ctx
        .spawn(async move {
            let mut arr = [3u64; 256]; // 2048 bytes -> Large tier
            ctx.yield_now().await;
            arr[255] = 42;
            lrg_ref.set(arr[0] + arr[255]);
        })
        .map_err(|_| 23)?;
    let _ = exec.poll_ready_tasks(16);
    check(med_sum.get() == 106 && lrg_sum.get() == 45, 24)?;

    // 3. `TaskPool<F>` exact-sized homogeneous spawning + stress recycling.
    let mut probe_pool: Option<TaskPool<'_, _>> = None;
    if false {
        let sample = make_pool_fut(ctx, &pool_counter, 0);
        if let Some(ref p) = probe_pool {
            let _ = ctx.spawn_from_pool(p, sample);
        }
    }

    let _ = &mut probe_pool;
    let pool = arena.carve_task_pool(8).map_err(|_| 25)?;
    for i in 1..=8u64 {
        ctx.spawn_from_pool(&pool, make_pool_fut(ctx, &pool_counter, i))
            .map_err(|_| 26)?
            .detach();
    }

    check(pool.in_use() == 8 && pool.available() == 0, 27)?;
    check(
        ctx.spawn_from_pool(&pool, make_pool_fut(ctx, &pool_counter, 99))
            .is_err(),
        28,
    )?;

    let _ = exec.poll_ready_tasks(64);
    check(pool.in_use() == 0 && pool.available() == 8, 29)?;
    check(pool_counter.get() == 36, 30)?;

    // 4. Spawn + yield + wake + complete churn (Miri pinning & unwind gate), exercising both
    //    `spawn_from_pool_batch_with` and `spawn_batch_with`.
    let iters: u64 = if cfg!(miri) { 32 } else { 100_000 };
    for b in 0..(iters / 8) {
        if (b & 1) == 0 {
            let n = ctx.spawn_from_pool_batch_with(&pool, 8, |_| make_pool_fut(ctx, &churn, 1));
            check(n == 8, 31)?;
        } else {
            let n = ctx.spawn_batch_with(6, |_| make_pool_fut(ctx, &churn, 1));
            check(n == 6, 31)?;
            let n2 = ctx.spawn_from_pool_batch_with(&pool, 2, |_| make_pool_fut(ctx, &churn, 1));
            check(n2 == 2, 31)?;
        }

        let (_, done) = exec.poll_ready_tasks(64);
        check(done == 8, 32)?;
    }

    check(churn.get() == iters, 33)?;
    check(
        ctx.active_tasks() == 0 && pool.available() == 8 && ctx.available_inline_task_slots() == 6,
        34,
    )?;

    Ok(())
}

// ============================================================================
// 3. `TaskScope` Structured Cancellation, Self-Cancel, `race`, & DMA Deadlines
// ============================================================================

fn test_scopes_combinators_and_dma_deadlines(map: &mut MemoryMap) -> Result<(), i32> {
    let dropped_children = Cell::new(0usize);
    let self_cancel_drops = Cell::new(0usize);
    let race_out = Cell::new(0u32);
    let loser_dropped = Cell::new(0usize);
    let dl_out: Cell<Option<Result<u32, OsError>>> = Cell::new(None);
    let io_timeout_done: Cell<Option<OsError>> = Cell::new(None);

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0x5202));
    if cfg!(miri) {
        cfg.max_tasks = 16;
        cfg.max_scopes = 8;
        cfg.max_timers = 16;
        cfg.max_inflight_io = 16;
        cfg.inline_slabs = InlineSlabConfig::new(12, 2, 2);
    } else {
        cfg.max_tasks = 64;
        cfg.inline_slabs = InlineSlabConfig::new(48, 8, 8);
    }

    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 40)?;
    let ctx = exec.ctx();
    let sem = arena.carve_semaphore(2, 16).map_err(|_| 41)?;
    let io_pool_val = arena
        .carve_io_pool(IoPoolConfig::page_4k(8, 4096))
        .map_err(|_| 42)?;
    let io_pool: &carbyne_io::IoPool<'_> = arena.alloc_val(io_pool_val).map_err(|_| 42)?;

    // 1. Structured `TaskScope` drop cancels live children and immediately drops held permits!
    let dropped_ref = &dropped_children;
    {
        let scope = ctx.create_scope().map_err(|_| 43)?;
        for _ in 0..2 {
            scope
                .spawn(async move {
                    let _guard = DropCounter(dropped_ref);
                    let _permit = sem.acquire(ctx, 1, None).await.ok();
                    let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
                })
                .map_err(|_| 44)?
                .detach();
        }

        let _ = exec.poll_ready_tasks(16);
        check(scope.active_tasks() == 2, 45)?;
        check(sem.available() == 0 && sem.in_use() == 2, 46)?;
        // Drop `scope` without `join_all` -> must synchronously cancel & drop both children!
    }

    check(dropped_children.get() == 2, 47)?;
    check(ctx.active_tasks() == 0, 48)?;
    check(sem.available() == 2 && sem.in_use() == 0, 49)?;

    // 2. Self-cancelling task inside a `TaskScope` (`ctx.cancel_task(own_id)` + sibling cancel!).
    let sc_ref = &self_cancel_drops;
    {
        let scope = ctx.create_scope().map_err(|_| 50)?;
        let h_sib = scope
            .spawn(async move {
                let _g = DropCounter(sc_ref);
                let _ = ctx.sleep(Duration::from_secs_saturating(10)).await;
            })
            .map_err(|_| 51)?;
        scope
            .spawn(async move {
                let _g = DropCounter(sc_ref);
                let _ = h_sib.cancel();
                if let Some(me) = ctx.current_task_id() {
                    let _ = ctx.cancel_task(me);
                }

                ctx.yield_now().await;
            })
            .map_err(|_| 52)?
            .detach();
        let _ = exec.poll_ready_tasks(16);
        check(scope.active_tasks() == 0 && ctx.active_tasks() == 0, 53)?;
        check(self_cancel_drops.get() == 2, 54)?;
    }

    // 3. `race` deterministic tie-breaking + loser drop, and `with_deadline` expiry.
    let race_ref = &race_out;
    let loser_ref = &loser_dropped;
    ctx.spawn(async move {
        let g = DropCounter(loser_ref);
        let res = race(async { 11u32 }, async move {
            let _keep = g;
            ctx.yield_now().await;
            22u32
        })
        .await;
        if let Either::Left(v) = res {
            race_ref.set(v);
        }
    })
    .map_err(|_| 55)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    check(race_out.get() == 11 && loser_dropped.get() == 1, 56)?;

    let dl_ref = &dl_out;
    ctx.spawn(async move {
        let dl = ctx.deadline_in(Duration::from_millis_saturating(5));
        let r = with_deadline(ctx, Some(dl), async move {
            let _ = ctx.sleep(Duration::from_millis_saturating(50)).await;
            7u32
        })
        .await;
        dl_ref.set(Some(r));
    })
    .map_err(|_| 57)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    check(dl_out.get().is_none(), 58)?;
    let exp = exec.advance_time(Instant::from_nanos(5_000_000));
    check(exp == 1, 59)?;
    let _ = exec.poll_ready_tasks(8);
    check(
        matches!(dl_out.get(), Some(Err(e)) if e.kind() == ErrorKind::TimedOut),
        60,
    )?;

    // 4. DMA-Safe `IoFuture` Deadline Cancellation vs `Zombie` Drop!
    // (a) Deadline expires while `Submitted` -> must issue `ASYNC_CANCEL` and keep `IoBuf` pinned
    //     until kernel CQE arrives, then return `(Err(TimedOut), buf)`.
    let file = FileCap::new_buffered(RawIoHandle::Virtual {
        id: 9,
        generation: 1,
    });
    let buf_a = io_pool.acquire_one().ok_or(61)?;
    check(io_pool.available() == 7, 62)?;

    let io_to_ref = &io_timeout_done;
    ctx.spawn(async move {
        let dl = ctx.deadline_in(Duration::from_millis_saturating(10));
        let (res, recovered_buf) = ctx.read_at(&file, 0, buf_a, Some(dl)).await;
        io_to_ref.set(res.err());
        drop(recovered_buf);
    })
    .map_err(|_| 63)?
    .detach();

    let _ = exec.poll_ready_tasks(8);
    let mut staged_key = None;
    let flushed = exec.flush_staged_io(8, |v| {
        staged_key = Some(v.key);
    });

    check(flushed == 1 && staged_key.is_some(), 64)?;
    let op_key = staged_key.ok_or(65)?;

    // Advance past the 10ms deadline while DMA is LIVE in the simulated kernel!
    let _ = exec.advance_time(Instant::from_nanos(20_000_000));
    let _ = exec.poll_ready_tasks(8);
    // CRITICAL INVARIANT: `io_timeout_done` MUST still be `None` and `io_pool.available()` MUST
    // still be `7` because the kernel hasn't posted the cancellation CQE yet!
    check(io_timeout_done.get().is_none(), 66)?;
    check(io_pool.available() == 7, 67)?;
    check(exec.pop_cancel_request() == Some(op_key), 68)?;

    // Now deliver the kernel's `Canceled` CQE!
    let cqe = Completion::for_key(op_key, Err(OsError::canceled()), CompletionFlags::NONE);
    let _ = exec.reap_completions(&[cqe]);
    let _ = exec.poll_ready_tasks(8);
    check(
        matches!(io_timeout_done.get(), Some(e) if e.kind() == ErrorKind::TimedOut),
        69,
    )?;
    check(io_pool.available() == 8, 70)?;

    // (b) Dropping `IoFuture` via `race` while `Submitted` -> transitions to `Zombie`, retains `IoBuf`
    //     until CQE arrives, and recycles `IoBuf` automatically upon CQE reap!
    let conn = TcpConn::from_raw(RawIoHandle::Virtual {
        id: 10,
        generation: 1,
    });
    let buf_b = io_pool.acquire_one().ok_or(71)?;
    ctx.spawn(async move {
        let _ = race(
            ctx.recv_some(&conn, buf_b, None),
            ctx.sleep(Duration::from_millis_saturating(2)),
        )
        .await;
    })
    .map_err(|_| 72)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    let mut zombie_key = None;
    let _ = exec.flush_staged_io(8, |v| zombie_key = Some(v.key));
    let zk = zombie_key.ok_or(73)?;

    // Expire the 2ms sleep so `race` drops `recv_some` while `Submitted`.
    let _ = exec.advance_time(Instant::from_nanos(25_000_000));
    let _ = exec.poll_ready_tasks(8);
    check(ctx.active_tasks() == 0, 74)?;
    check(io_pool.available() == 7, 75)?; // Pinned in `Zombie` slot!
    check(exec.pop_cancel_request() == Some(zk), 76)?;

    // Kernel posts late `Ok(64)` CQE -> `Zombie` slot reclaims `buf_b` back into `io_pool`!
    let late_cqe = Completion::for_key(zk, Ok(64), CompletionFlags::NONE);
    let _ = exec.reap_completions(&[late_cqe]);
    check(io_pool.available() == 8, 77)?;
    Ok(())
}

// ============================================================================
// 4. `SchedGroup` QoS Proportional Share & Anti-Starvation Proof
// ============================================================================

fn test_qos_anti_starvation(map: &mut MemoryMap) -> Result<(), i32> {
    let stop_bg = Cell::new(false);
    let bg_polls = Cell::new(0u64);
    let rt_seen = Cell::new(0u64);
    let rt_yields = Cell::new(0u64);
    let bg_yields = Cell::new(0u64);
    let done_prop = Cell::new(false);

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(2), Seed::from_u64(0x5203));
    cfg.max_tasks = 32;

    if cfg!(miri) {
        cfg.max_scopes = 8;
        cfg.max_timers = 16;
        cfg.max_inflight_io = 16;
        cfg.inline_slabs = InlineSlabConfig::new(16, 4, 2);
        cfg.coop_budget = 8;
    }

    cfg.pure_virtual_vruntime = true;
    cfg.default_shares = shares::BACKGROUND;
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 80)?;
    let ctx = exec.ctx();

    let bg_group = ctx
        .create_sched_group(
            SchedGroupConfig::new("background", shares::BACKGROUND).with_task_quota(4),
        )
        .map_err(|_| 81)?;
    let rt_group = ctx
        .create_sched_group(SchedGroupConfig::new("realtime", shares::REALTIME).with_task_quota(4))
        .map_err(|_| 82)?;
    check(ctx.sched_group_count() == 3, 83)?;

    // Ready `LocalChannel` that `Background` spins on continuously (ping-pong self-send/recv),
    // exercising the `Coop` budget so a tight ready channel loop NEVER monopolizes the shard!
    let spin_seed_items = if cfg!(miri) { 16u64 } else { 64u64 };
    let spin_chan = arena.carve_local_channel::<u64>(128, 8).map_err(|_| 84)?;
    for i in 0..spin_seed_items {
        spin_chan.try_send(i).map_err(|_| 85)?;
    }

    let stop_bg_ref = &stop_bg;
    let bg_polls_ref = &bg_polls;
    let _bg_h = ctx
        .spawn_in_group(bg_group, async move {
            while !stop_bg_ref.get() {
                if let Ok(Some(v)) = spin_chan.recv(ctx, None).await {
                    let _ = spin_chan.send(ctx, v.wrapping_add(1), None).await;
                }

                bg_polls_ref.set(bg_polls_ref.get() + 1);
            }
        })
        .map_err(|_| 86)?;

    // Warm up `Background` saturation.
    let warm_budget = if cfg!(miri) { 8 } else { 32 };
    let (warm_p, _) = exec.poll_ready_tasks(warm_budget);
    check(warm_p == warm_budget, 87)?;

    // Anti-Starvation Gate: Wake a `Realtime` task 128 times at varying points during `Background`
    // CPU saturation; assert `Realtime` runs within `<= 4` polls (`<= 1` `task_quota` window)!
    let trials = if cfg!(miri) { 4 } else { 128 };
    let wake_chan = arena.carve_local_channel::<u64>(8, 8).map_err(|_| 88)?;
    let rt_seen_ref = &rt_seen;
    let _rt_h = ctx
        .spawn_in_group(rt_group, async move {
            while let Ok(Some(seq)) = wake_chan.recv(ctx, None).await {
                rt_seen_ref.set(seq);
            }
        })
        .map_err(|_| 89)?;
    let _ = exec.poll_ready_tasks(4);

    for seq in 1..=trials {
        // Advance background spinner by `(seq % 5)` polls first so we hit mid-burst boundaries too.
        for _ in 0..(seq % 5) {
            let _ = exec.poll_ready_tasks(1);
        }

        wake_chan.try_send(seq).map_err(|_| 90)?;

        let mut polls_until_rt = 0usize;
        while rt_seen.get() != seq && polls_until_rt < 16 {
            let (p, _) = exec.poll_ready_tasks(1);
            polls_until_rt += p;
        }

        // `bg_group` has `task_quota = 4`, and each poll picks one group; across single-poll
        // `poll_ready_tasks(1)` calls, `pick_next_group` immediately selects `rt_group` on the
        // VERY FIRST poll (`polls_until_rt == 1`, well within `<= 4` / `64` ops)!
        check(rt_seen.get() == seq && polls_until_rt <= 4, 91)?;
    }

    wake_chan.close();
    stop_bg.set(true);
    let _ = exec.poll_ready_tasks(64);
    check(ctx.active_tasks() == 0, 92)?;

    // Proportional-Share Gate: Two continuously yielding tasks (`1,000` vs `100` shares -> `10:1`).
    let rt_y_ref = &rt_yields;
    let bg_y_ref = &bg_yields;
    let done_p_ref = &done_prop;
    let _h1 = ctx
        .spawn_in_group(rt_group, async move {
            while !done_p_ref.get() {
                rt_y_ref.set(rt_y_ref.get() + 1);
                ctx.yield_now().await;
            }
        })
        .map_err(|_| 93)?;
    let _h2 = ctx
        .spawn_in_group(bg_group, async move {
            while !done_p_ref.get() {
                bg_y_ref.set(bg_y_ref.get() + 1);
                ctx.yield_now().await;
            }
        })
        .map_err(|_| 94)?;

    let total_polls = if cfg!(miri) { 88 } else { 2_200 };
    let _ = exec.poll_ready_tasks(total_polls);
    let r = rt_yields.get();
    let b = bg_yields.get();
    // Exact 10:1 share ratio within integer quota rounding (`~2000` vs `~200`).
    check(b > 0 && r >= b * 8 && r <= b * 12, 95)?;
    done_prop.set(true);
    let _ = exec.poll_ready_tasks(16);
    check(ctx.active_tasks() == 0, 96)?;
    Ok(())
}

// ============================================================================
// 5. `Gate`, `LocalMutex`, `LocalChannel`, & 1M-Op `Semaphore` Cancel Fuzz
// ============================================================================

#[allow(clippy::cast_possible_truncation)]
fn test_sync_primitives_and_fuzz(
    map: &mut MemoryMap,
    runner: &carbyne_prop::PropRunner,
) -> Result<(), i32> {
    const TOTAL_PERMITS: u32 = 16;
    const SLOTS: usize = 32;
    let drained = Cell::new(false);

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(3), Seed::from_u64(0x5204));
    if cfg!(miri) {
        cfg.max_tasks = 32;
        cfg.max_scopes = 8;
        cfg.max_timers = 64;
        cfg.max_inflight_io = 16;
        cfg.inline_slabs = InlineSlabConfig::new(24, 4, 2);
    } else {
        cfg.max_tasks = 128;
        cfg.max_timers = 256;
        cfg.inline_slabs = InlineSlabConfig::new(96, 16, 16);
    }

    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 100)?;
    let ctx = exec.ctx();

    // 1. `Gate` lifecycle: enter, close waits for guards, post-close rejects with GateClosedError.
    let gate = arena.carve_gate(8).map_err(|_| 101)?;
    let g1 = gate.enter().map_err(|_| 102)?;
    let g2 = gate.enter().map_err(|_| 103)?;
    check(gate.holders() == 2, 104)?;

    let drained_ref = &drained;
    ctx.spawn(async move {
        gate.close(ctx).await;
        drained_ref.set(true);
    })
    .map_err(|_| 105)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    check(!drained.get() && gate.is_closing(), 106)?;
    check(gate.enter().is_err(), 107)?;

    drop(g1);
    let _ = exec.poll_ready_tasks(8);
    check(!drained.get(), 108)?;
    drop(g2);
    let _ = exec.poll_ready_tasks(8);
    check(drained.get() && gate.holders() == 0, 109)?;

    // 2. `LocalMutex` strict FIFO + mid-queue / Granted cancellation forwarding!
    let mtx = arena.carve_local_mutex(10u64, 32).map_err(|_| 110)?;
    let order = arena.carve_local_channel::<u64>(16, 8).map_err(|_| 111)?;
    let hold_guard = mtx.try_lock().ok_or(112)?;

    let h_a = ctx
        .spawn(async move {
            if let Ok(mut g) = mtx.lock(ctx, None).await {
                *g += 1;
                let _ = order.try_send(1);
            }
        })
        .map_err(|_| 113)?;
    let h_b_cancel = ctx
        .spawn(async move {
            if let Ok(mut g) = mtx.lock(ctx, None).await {
                *g += 100;
                let _ = order.try_send(2);
            }
        })
        .map_err(|_| 114)?;
    let _h_c = ctx
        .spawn(async move {
            if let Ok(mut g) = mtx.lock(ctx, None).await {
                *g += 10;
                let _ = order.try_send(3);
            }
        })
        .map_err(|_| 115)?;
    let _ = exec.poll_ready_tasks(16);
    // Cancel `h_b_cancel` mid-queue, AND also test cancelling `h_a` AFTER `hold_guard` drops (when `h_a` is `Granted`!)
    check(h_b_cancel.cancel(), 116)?;
    drop(hold_guard);
    // Right now `h_a` has been `Granted` the lock in `unlock_or_pass` BEFORE `h_a` is polled!
    // Cancelling `h_a` now MUST pass the lock cleanly to `_h_c` without deadlocking!
    check(h_a.cancel(), 117)?;
    let _ = exec.poll_ready_tasks(16);
    check(!mtx.is_locked(), 118)?;

    check(
        order.try_recv() == Some(3) && order.try_recv().is_none(),
        119,
    )?;

    let g_check = mtx.try_lock().ok_or(120)?;
    check(*g_check == 20, 121)?;
    drop(g_check);

    // 3. `LocalChannel` batch send/recv, close drain, and notified-waiter drop forwarding!
    let ch = arena.carve_local_channel::<u32>(4, 16).map_err(|_| 122)?;
    let mut src = [Some(1u32), Some(2), Some(3), Some(4)];
    let pushed_n = ch.try_send_batch(&mut src);
    check(pushed_n == 4 && ch.len() == 4, 124)?;

    // Queue two blocked senders (`5` and `6`), pop 1 item (notifying sender `5`), then cancel sender `5`
    // BEFORE it runs -> notification MUST forward to sender `6`!
    let h_tx5 = ctx
        .spawn(async move {
            let _ = ch.send(ctx, 5, None).await;
        })
        .map_err(|_| 125)?;
    let _h_tx6 = ctx
        .spawn(async move {
            let res = ch.send(ctx, 6, None).await;
            if let Err(ChannelSendError::Closed(_)) = res {}
        })
        .map_err(|_| 126)?;
    let _ = exec.poll_ready_tasks(8);
    check(ch.try_recv() == Some(1), 127)?;
    check(h_tx5.cancel(), 128)?;
    let _ = exec.poll_ready_tasks(8);
    let mut batch_dst = [MaybeUninit::<u32>::uninit(); 4];
    let got = ch.try_recv_batch(&mut batch_dst);
    check(got == [2, 3, 4, 6], 129)?;
    ch.close();

    // 4. 1,000,000-Op `Semaphore` Cancellation & Permit Conservation Fuzz!
    // Directly polls/drops/expires a table of `SemaphoreAcquire` futures and held `SemaphorePermit`s,
    // checking `sem.available() + sem.in_use() == TOTAL` on EVERY SINGLE OPERATION!
    let fuzz_sem = arena.carve_semaphore(TOTAL_PERMITS, 64).map_err(|_| 130)?;
    let mut waiters: [Option<SemaphoreAcquire<'_>>; SLOTS] = [const { None }; SLOTS];
    let mut permits: [Option<SemaphorePermit<'_>>; SLOTS] = [const { None }; SLOTS];
    let mut rng = runner.rng_for("semaphore_permit_conservation");
    let mut now_ns = 100_000_000u64;

    let noop_waker = core::task::Waker::noop();
    let mut noop_cx = Context::from_waker(noop_waker);

    let fuzz_ops: usize = if cfg!(miri) {
        80
    } else if cfg!(debug_assertions) {
        100_000
    } else {
        1_000_000
    };

    for step in 0..fuzz_ops {
        let idx = rng.range_usize(SLOTS);
        match rng.range_usize(6) {
            0 | 1 => {
                // Start or poll a `SemaphoreAcquire` with 1..=4 permits and optional deadline.
                if waiters[idx].is_none() {
                    let count = (rng.range_usize(4) as u32) + 1;
                    let dl = if rng.range_usize(3) == 0 {
                        Some(Deadline::at(Instant::from_nanos(
                            now_ns + ((rng.range_usize(8) as u64 + 1) * 20_000),
                        )))
                    } else {
                        None
                    };

                    waiters[idx] = Some(fuzz_sem.acquire(ctx, count, dl));
                }

                if let Some(ref mut fut) = waiters[idx] {
                    // SAFETY: `waiters` lives at a fixed stack frame for the duration of this loop;
                    // slots are only overwritten after dropping any previous `SemaphoreAcquire` in place.
                    #[allow(unsafe_code)]
                    let pinned = unsafe { Pin::new_unchecked(fut) };
                    match pinned.poll(&mut noop_cx) {
                        Poll::Ready(Ok(p)) => {
                            waiters[idx] = None;
                            // Store or immediately drop old permit at `idx`.
                            permits[idx] = Some(p);
                        }
                        Poll::Ready(Err(e)) if e.kind() == ErrorKind::TimedOut => {
                            waiters[idx] = None;
                        }
                        Poll::Ready(Err(_)) => return Err(131),
                        Poll::Pending => {}
                    }
                }
            }
            2 => {
                // Randomly drop/cancel a queued OR `Granted`-but-unpolled waiter!
                waiters[idx] = None;
            }
            3 => {
                // Release a held permit (potentially transitioning head waiters to `Granted`!).
                permits[idx] = None;
            }
            4 => {
                // Non-blocking `try_acquire`.
                if permits[idx].is_none() {
                    let count = (rng.range_usize(3) as u32) + 1;
                    permits[idx] = fuzz_sem.try_acquire(count);
                }
            }
            _ => {
                // Advance time to trigger timer wheel deadline expirations!
                now_ns = now_ns.wrapping_add(25_000);
                let _ = exec.advance_time(Instant::from_nanos(now_ns));
            }
        }

        // IRONCLAD INVARIANT: Total permits are strictly conserved across every possible state transition!
        if fuzz_sem.available().wrapping_add(fuzz_sem.in_use()) != TOTAL_PERMITS {
            let _ = step;
            return Err(132);
        }
    }

    for w in &mut waiters {
        *w = None;
    }

    for p in &mut permits {
        *p = None;
    }

    check(
        fuzz_sem.available() == TOTAL_PERMITS
            && fuzz_sem.in_use() == 0
            && fuzz_sem.waiter_count() == 0,
        133,
    )?;

    Ok(())
}

// ============================================================================
// 6. External `Waker` Bitset, `__CARBYNE_DEBUG_ROOT`, & Hard-Crash Forget Seam
// ============================================================================

static NOTIFY_CALLS: AtomicUsize = AtomicUsize::new(0);

struct TestWakeNotifier(usize);

impl carbyne_runtime::RemoteWakeNotify for TestWakeNotifier {
    fn notify(&self) {
        let _ = NOTIFY_CALLS.fetch_add(self.0.max(1), Ordering::Relaxed);
    }
}

static TEST_WAKE_NOTIFIER: TestWakeNotifier = TestWakeNotifier(3);

fn test_wakers_debug_root_and_hard_crash(map: &mut MemoryMap) -> Result<(), i32> {
    let captured_waker: Cell<Option<core::task::Waker>> = Cell::new(None);
    let woken_flag = Cell::new(false);
    let crash_drops = Cell::new(0usize);

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(4), Seed::from_u64(0x5205));
    if cfg!(miri) {
        cfg.max_tasks = 16;
        cfg.max_scopes = 4;
        cfg.max_timers = 16;
        cfg.max_inflight_io = 16;
        cfg.inline_slabs = InlineSlabConfig::new(8, 2, 1);
    }

    let mut exec = ShardExecutor::new_in_with_notify(&mut arena, cfg, Some(&TEST_WAKE_NOTIFIER))
        .map_err(|_| 140)?;
    let ctx = exec.ctx();

    // 1. Verify `__CARBYNE_DEBUG_ROOT` registration & `WaitReason` introspection!
    check(__CARBYNE_DEBUG_ROOT.magic == DEBUG_ROOT_MAGIC, 141)?;
    check(__CARBYNE_DEBUG_ROOT.version == DEBUG_ROOT_VERSION, 142)?;
    check(
        __CARBYNE_DEBUG_ROOT
            .registered_count
            .load(Ordering::Acquire)
            >= 1,
        143,
    )?;

    let sem = arena.carve_semaphore(1, 8).map_err(|_| 144)?;
    let _held_permit = sem.try_acquire(1).ok_or(144)?;

    let h_sem = ctx
        .spawn(async move {
            let _ = sem.acquire(ctx, 1, None).await;
        })
        .map_err(|_| 145)?;
    let cap_w_ref = &captured_waker;
    let woken_ref = &woken_flag;
    let _h_ext = ctx
        .spawn(async move {
            let mut first = true;
            poll_fn(|cx| {
                if first {
                    first = false;
                    cap_w_ref.set(Some(cx.waker().clone()));
                    Poll::Pending
                } else {
                    woken_ref.set(true);
                    Poll::Ready(())
                }
            })
            .await;
        })
        .map_err(|_| 146)?;

    let _ = exec.poll_ready_tasks(8);
    // Inspect `h_sem`'s `TaskHeader` inside `ShardDebugHeader`!
    let mut saw_sem_wait = false;
    exec.with_task_headers(|headers| -> Result<(), i32> {
        for th in headers {
            if th.task_key_raw == h_sem.task_id().to_u64() {
                check(th.state == TaskExecState::Waiting as u8, 147)?;
                let wr = th.wait_reason();
                check(
                    wr.kind == WaitKind::Semaphore as u8 && wr.primary_id == sem.id(),
                    148,
                )?;

                saw_sem_wait = true;
            }
        }

        Ok(())
    })?;

    check(saw_sem_wait, 149)?;

    // Fire external `Waker` (`wake_by_ref` + `clone` + `wake` deduplication!).
    NOTIFY_CALLS.store(0, Ordering::Relaxed);
    let w1 = captured_waker.take().ok_or(150)?;
    let w2 = w1.clone();
    w1.wake_by_ref();
    w2.wake(); // Deduplicated bitset!
    check(NOTIFY_CALLS.load(Ordering::Relaxed) == 3, 151)?;
    let _ = exec.poll_ready_tasks(8);
    check(woken_flag.get(), 152)?;

    let _ = h_sem.cancel();
    // Verify `Log2Hist` bucket & quantile math.
    let hist = &ctx.debug_header().poll_ns_hist;
    for v in [0u64, 1, 7, 64, 512, 4096] {
        hist.record(v);
    }

    check(hist.total_count() == 6, 153)?;
    check(hist.quantile_upper_bound(50, 100) >= 7, 154)?;
    check(hist.quantile_upper_bound(100, 100) >= 4096, 155)?;

    drop(exec);

    // 2. Verify `prepare_hard_crash_forget` + `core::mem::forget` inside `Scratch` rewind!
    let crash_sc_bytes = if cfg!(miri) { 128 * 1024 } else { 1024 * 1024 };
    let mut scratch = arena
        .carve_scratch(crash_sc_bytes, Align::PAGE_4K)
        .map_err(|_| 156)?;
    let crash_ref = &crash_drops;

    {
        let mut scope_arena = scratch.scope();
        let mut crash_cfg = ShardConfig::new(ShardId::new(7), Seed::from_u64(0x5206));
        crash_cfg.max_tasks = 16;

        if cfg!(miri) {
            crash_cfg.max_scopes = 4;
            crash_cfg.max_timers = 8;
            crash_cfg.max_inflight_io = 8;
        }

        crash_cfg.inline_slabs = InlineSlabConfig::new(8, 2, 1);
        let mut crash_exec = scope_arena
            .carve_shard_executor(crash_cfg)
            .map_err(|_| 157)?;
        let c_ctx = crash_exec.ctx();
        c_ctx
            .spawn(async move {
                let _must_not_drop_on_power_cut = DropCounter(crash_ref);
                let _ = c_ctx.sleep(Duration::from_secs_saturating(300)).await;
            })
            .map_err(|_| 158)?
            .detach();
        let _ = crash_exec.poll_ready_tasks(4);

        // Simulate abrupt power-cord pull: unregister debug slot ONLY, forget executor without running task Drops!
        crash_exec.prepare_hard_crash_forget();
        core::mem::forget(crash_exec);
    }

    // Task `Drop` must NOT have executed during hard power loss!
    check(crash_drops.get() == 0, 159)?;
    check(
        __CARBYNE_DEBUG_ROOT
            .registered_count
            .load(Ordering::Acquire)
            == 0,
        160,
    )?;

    Ok(())
}

/// Tests all L1 ready-nursery & stationary-FIFO fast-burst edge transitions:
/// 1) Batch + single-item interleaving preserves strict FIFO order (`0..18`),
/// 2) Mid-poll `spawn` during a stationary yield pass (`sync_fast_burst_cold` with `from_nursery` & `prior_yield_passes > 0`),
/// 3) Partial `poll_ready_tasks(80)` budget stop on a 64-task nursery batch,
/// 4) Overflow batch (`> 64` tasks) spilling cleanly to the ring.
fn test_nursery_and_stationary_fifo_invariants(map: &mut MemoryMap) -> Result<(), i32> {
    let mut arena = map.arena();
    let seq = Cell::new(0usize);
    let order_ok = Cell::new(true);
    let write_step = Cell::new(0usize);
    let done_count = Cell::new(0u32);
    let log = arena.alloc_with(16, |_| Cell::new(0u32)).map_err(|_| 175)?;

    let record = |expected: usize| {
        if seq.get() != expected {
            order_ok.set(false);
        }

        seq.set(expected + 1);
    };

    let push_evt = |tag: u32| {
        let idx = write_step.get();
        if let Some(slot) = log.get(idx) {
            slot.set(tag);
            write_step.set(idx + 1);
        }
    };

    let mut cfg = ShardConfig::new(ShardId::new(11), Seed::from_u64(0xCAFE_1111));
    cfg.max_tasks = if cfg!(miri) { 80 } else { 256 };
    if cfg!(miri) {
        cfg.max_scopes = 4;
        cfg.max_timers = 8;
        cfg.max_inflight_io = 8;
    }

    cfg.inline_slabs = if cfg!(miri) {
        InlineSlabConfig::new(72, 2, 1)
    } else {
        InlineSlabConfig::new(200, 32, 16)
    };

    cfg.register_debug_root = false;
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 170)?;
    let ctx = exec.ctx();

    // 1. Interleave `spawn_batch_with(8)` + single `spawn` + `spawn_batch_with(8)` -> exact FIFO `0..17`!
    let n1 = ctx.spawn_batch_with(8, |i| async move {
        record(i);
    });

    check(n1 == 8, 171)?;
    ctx.spawn(async move {
        record(8);
    })
    .map_err(|_| 172)?
    .detach();
    let n2 = ctx.spawn_batch_with(8, |i| async move {
        record(9 + i);
    });

    check(n2 == 8, 173)?;
    let (p1, c1) = exec.poll_ready_tasks(64);
    check(
        p1 == 17 && c1 == 17 && seq.get() == 17 && order_ok.get(),
        174,
    )?;

    // 2. Stationary yield pass (`prior_yield_passes = 1`) interrupted mid-Pass-1 by `ctx.spawn`!
    let spawned_four = ctx.spawn_batch_with(4, |i| async move {
        ctx.yield_now().await;
        if i == 1 {
            // Spawns task `4` mid-poll on Pass 1 -> must enqueue AFTER `[T2, T3]`!
            if let Ok(h) = ctx.spawn(async move {
                push_evt(99);
            }) {
                h.detach();
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let tag = ((i + 1) * 10) as u32;
        push_evt(tag);
    });

    check(spawned_four == 4, 176)?;
    let (_, c2) = exec.poll_ready_tasks(32);
    check(c2 == 5 && write_step.get() == 5, 177)?;

    // Expected Pass 1 completion order: T0 (10), T1 (20), T2 (30), T3 (40), then child (99).
    check(
        log.first().map(Cell::get) == Some(10)
            && log.get(1).map(Cell::get) == Some(20)
            && log.get(2).map(Cell::get) == Some(30)
            && log.get(3).map(Cell::get) == Some(40)
            && log.get(4).map(Cell::get) == Some(99),
        178,
    )?;

    // 3. Partial `poll_ready_tasks(80)` on a 64-task yielding nursery batch (`64` yield + `16` complete, then `48` complete).
    let done_ref = &done_count;
    let n64 = ctx.spawn_batch_with(64, |_| async move {
        ctx.yield_now().await;
        done_ref.set(done_ref.get() + 1);
    });

    check(n64 == 64, 179)?;
    let (p_part1, c_part1) = exec.poll_ready_tasks(80);
    check(
        p_part1 == 80 && c_part1 == 16 && done_count.get() == 16,
        180,
    )?;

    let (p_part2, c_part2) = exec.poll_ready_tasks(80);
    check(
        p_part2 == 48 && c_part2 == 48 && done_count.get() == 64,
        181,
    )?;

    // 4. Overflow batch (`150 > 64`) spilling cleanly through nursery -> ring.
    done_count.set(0);
    let n_over = if cfg!(miri) { 68usize } else { 150usize };
    let n150 = ctx.spawn_batch_with(n_over, |_| async move {
        ctx.yield_now().await;
        done_ref.set(done_ref.get() + 1);
    });

    check(n150 == n_over, 182)?;
    let (p_big, c_big) = exec.poll_ready_tasks(512);
    check(
        p_big == n_over * 2 && c_big == n_over && done_count.get() as usize == n_over,
        183,
    )?;

    Ok(())
}

/// Adversarial Stopping Point #1 regression suite verifying:
/// 1) `C1`: Waking `96` (`> 64`) external `Waker`s before a single drain loses zero wakeups,
/// 2) `C3`: Re-entrant `ctx.spawn` inside `spawn_batch_with`'s `make_fut` + excess future drops on capacity overflow,
/// 3) `C4`: `Waker` outliving hard crash + `Scratch` memory overwrite (`0xAA`) is 100% UAF-free, AND stale-generation `Waker` never spuriously polls a reused slot,
/// 4) `H1`: Scoped sibling tasks completing in the fast-burst "all done" batch leave sibling `A` linked so `TaskScope::drop` cancels `A`,
/// 5) `H2`: `> 2 * max_tasks` `spawn`+`cancel_task` tombstone storm in a single poll compacts cleanly without stranding tasks,
/// 6) `H7`: `IoMultishot` delivers intermediate `CompletionFlags::MORE` items in exact FIFO order,
/// 7) `M3` & `M7`: `SemaphorePermit::forget_permits` invalidates oversized queued waiters (`EINVAL`), and `LocalChannel` preserves strict FIFO under spurious wakes.
fn test_adversarial_sp1_gauntlet(map: &mut MemoryMap) -> Result<(), i32> {
    let mut arena = map.arena();
    let n_wake = if cfg!(miri) { 68usize } else { 96usize };
    let woken_96 = Cell::new(0u32);
    let waker_box: &[Cell<Option<core::task::Waker>>] = arena
        .alloc_with(n_wake, |_| Cell::new(None))
        .map_err(|_| 190)?;
    let reentrant_children = Cell::new(0u32);
    let spurious_polls = Cell::new(0u32);
    let stale_waker: Cell<Option<core::task::Waker>> = Cell::new(None);
    let scope_a_dropped = Cell::new(0usize);
    let tombstone_survivor = Cell::new(false);
    let ms_received: &[Cell<u32>] = arena.alloc_with(8, |_| Cell::new(0u32)).map_err(|_| 190)?;
    let ms_count = Cell::new(0usize);
    let forget_big_res: Cell<Option<OsError>> = Cell::new(None);
    let forget_small_ok = Cell::new(false);
    let chan_fifo_first = Cell::new(0u32);
    let second_waiter_waker: Cell<Option<core::task::Waker>> = Cell::new(None);

    let mut cfg = ShardConfig::new(ShardId::new(12), Seed::from_u64(0xA11_CE51));
    cfg.max_tasks = if cfg!(miri) { 72 } else { 128 };
    if cfg!(miri) {
        cfg.max_scopes = 8;
        cfg.max_timers = 16;
        cfg.max_inflight_io = 16;
    }

    cfg.inline_slabs = if cfg!(miri) {
        InlineSlabConfig::new(72, 4, 4)
    } else {
        InlineSlabConfig::new(112, 8, 8)
    };

    cfg.register_debug_root = false;
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 191)?;
    let ctx = exec.ctx();

    // 1. C1: Wake `n_wake` (> 64) tasks via external `Waker::wake()` before a single drain!
    let woken_ref = &woken_96;
    let n96 = ctx.spawn_batch_with(n_wake, |i| async move {
        let mut parked = false;
        poll_fn(|cx| {
            if parked {
                woken_ref.set(woken_ref.get() + 1);
                Poll::Ready(())
            } else {
                parked = true;
                if let Some(slot) = waker_box.get(i) {
                    slot.set(Some(cx.waker().clone()));
                }

                Poll::Pending
            }
        })
        .await;
    });

    check(n96 == n_wake, 192)?;
    let _ = exec.poll_ready_tasks(128);
    check(woken_96.get() == 0, 193)?;

    for slot in waker_box {
        if let Some(w) = slot.take() {
            w.wake();
        }
    }

    let (_, done_96) = exec.poll_ready_tasks(256);
    check(done_96 == n_wake && woken_96.get() as usize == n_wake, 194)?;

    // 2. C3: Re-entrant `ctx.spawn` & `ctx.rand_u64` inside `spawn_batch_with`'s `make_fut`!
    let rc_ref = &reentrant_children;
    let n_outer = ctx.spawn_batch_with(8, |_| {
        let _ = ctx.rand_u64();
        if let Ok(h) = ctx.spawn(async move {
            rc_ref.set(rc_ref.get() + 1);
        }) {
            h.detach();
        }

        async move {
            rc_ref.set(rc_ref.get() + 10);
        }
    });

    check(n_outer == 8, 195)?;
    let (_, done_re) = exec.poll_ready_tasks(64);
    check(done_re == 16 && reentrant_children.get() == 88, 196)?;

    // 3. C4b: Generational `Waker` prevents spurious poll when slot is reused by a newer task!
    let stale_ref = &stale_waker;
    ctx.spawn(async move {
        poll_fn(|cx| {
            stale_ref.set(Some(cx.waker().clone()));
            Poll::Ready(())
        })
        .await;
    })
    .map_err(|_| 197)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    let old_w = stale_waker.take().ok_or(198)?;

    let sp_ref = &spurious_polls;
    let h_new = ctx
        .spawn(async move {
            poll_fn(|_| {
                sp_ref.set(sp_ref.get() + 1);
                Poll::<()>::Pending
            })
            .await;
        })
        .map_err(|_| 199)?;
    let _ = exec.poll_ready_tasks(8);
    check(spurious_polls.get() == 1, 200)?;
    // Waking `old_w` from the dead generation MUST NOT wake `h_new`!
    old_w.wake_by_ref();
    old_w.wake();
    let _ = exec.poll_ready_tasks(8);
    check(spurious_polls.get() == 1, 201)?;
    let _ = h_new.cancel();

    // 4. H1: Scoped siblings `B` & `C` complete in fast-burst "all done" batch while sibling `A` stays live, then `scope` drops!
    {
        let scope = ctx.create_scope().map_err(|_| 202)?;
        let scope_drop_ref = &scope_a_dropped;
        scope
            .spawn(async move {
                let _guard = DropCounter(scope_drop_ref);
                let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
            })
            .map_err(|_| 203)?
            .detach();
        // Poll `A` once so `A` parks on timer (`Waiting`).
        let _ = exec.poll_ready_tasks(4);
        check(scope.active_tasks() == 1 && scope_a_dropped.get() == 0, 204)?;

        // Spawn siblings `B` and `C` which both finish immediately in one fast-burst "all done" batch!
        scope.spawn(async {}).map_err(|_| 205)?.detach();
        scope.spawn(async {}).map_err(|_| 206)?.detach();
        let (_, done_bc) = exec.poll_ready_tasks(8);
        check(done_bc == 2 && scope.active_tasks() == 1, 207)?;
        // Dropping `scope` MUST still find and cancel `A`!
    }

    check(scope_a_dropped.get() == 1 && ctx.active_tasks() == 0, 208)?;

    // 5. H2: Tombstone storm (`> 2 * max_tasks` spawn+cancel pairs in 1 poll) compacts ready ring cleanly!
    {
        let surv_ref = &tombstone_survivor;
        #[cfg(miri)]
        {
            let mut storm_cfg = ShardConfig::new(ShardId::new(13), Seed::from_u64(0xA11_CE52));
            storm_cfg.max_tasks = 16;
            storm_cfg.max_scopes = 4;
            storm_cfg.max_timers = 8;
            storm_cfg.max_inflight_io = 8;
            storm_cfg.inline_slabs = InlineSlabConfig::new(16, 2, 2);
            storm_cfg.register_debug_root = false;
            let mut storm_exec = arena.carve_shard_executor(storm_cfg).map_err(|_| 209)?;
            let sctx = storm_exec.ctx();
            sctx.spawn(async move {
                for _ in 0..36usize {
                    if let Ok(h) = sctx.spawn(async {}) {
                        let _ = h.cancel();
                    }
                }

                if let Ok(h_live) = sctx.spawn(async move {
                    surv_ref.set(true);
                }) {
                    h_live.detach();
                }
            })
            .map_err(|_| 209)?
            .detach();
            let _ = storm_exec.poll_ready_tasks(32);
        }

        #[cfg(not(miri))]
        {
            ctx.spawn(async move {
                for _ in 0..400usize {
                    if let Ok(h) = ctx.spawn(async {}) {
                        let _ = h.cancel();
                    }
                }

                if let Ok(h_live) = ctx.spawn(async move {
                    surv_ref.set(true);
                }) {
                    h_live.detach();
                }
            })
            .map_err(|_| 209)?
            .detach();
            let _ = exec.poll_ready_tasks(32);
        }

        check(tombstone_survivor.get(), 210)?;
    }

    // 6. H7: `IoMultishot` delivers intermediate `MORE` CQEs in FIFO order + terminal CQE!
    let listener = TcpListenerCap::from_raw(RawIoHandle::Virtual {
        id: 88,
        generation: 1,
    });

    let ms_cnt_ref = &ms_count;
    ctx.spawn(async move {
        let mut stream = ctx.submit_multishot(Submission::accept(&listener, true));
        while let Some((res, flags)) = stream.next(None).await {
            if let Ok(fd_num) = res {
                let idx = ms_cnt_ref.get();
                if let Some(slot) = ms_received.get(idx) {
                    slot.set(fd_num);
                    ms_cnt_ref.set(idx + 1);
                }
            }

            if !flags.has_more() {
                break;
            }
        }
    })
    .map_err(|_| 211)?
    .detach();
    let _ = exec.poll_ready_tasks(4);
    let mut ms_key_opt = None;
    let _ = exec.flush_staged_io(4, |v| {
        ms_key_opt = Some(v.key);
    });

    let ms_key = ms_key_opt.ok_or(212)?;
    let _ = exec.reap_completions(&[
        Completion::for_key(ms_key, Ok(10), CompletionFlags::MORE),
        Completion::for_key(ms_key, Ok(11), CompletionFlags::MORE),
        Completion::for_key(ms_key, Ok(12), CompletionFlags::MORE),
        Completion::for_key(ms_key, Ok(13), CompletionFlags::NONE),
    ]);

    let _ = exec.poll_ready_tasks(16);
    check(
        ms_count.get() == 4
            && ms_received.first().map(Cell::get) == Some(10)
            && ms_received.get(1).map(Cell::get) == Some(11)
            && ms_received.get(2).map(Cell::get) == Some(12)
            && ms_received.get(3).map(Cell::get) == Some(13),
        213,
    )?;

    // 6b. `accept_stream` hands over every waiting connection in one turn and starts accepting
    // again once the standing operation ends.
    let acc_listener: &_ = arena
        .alloc_val(TcpListenerCap::from_raw(RawIoHandle::Virtual {
            id: 89,
            generation: 1,
        }))
        .map_err(|_| 400)?;
    let acc_count: &_ = arena.alloc_val(Cell::new(0u32)).map_err(|_| 400)?;
    ctx.spawn(async move {
        let mut incoming = ctx.accept_stream(acc_listener);
        while incoming.next(None).await.is_ok() {
            acc_count.set(acc_count.get() + 1);
        }
    })
    .map_err(|_| 401)?
    .detach();
    let _ = exec.poll_ready_tasks(4);
    let mut acc_key = None;
    let _ = exec.flush_staged_io(4, |v| acc_key = Some(v.key));
    let first_key = acc_key.take().ok_or(402)?;
    let _ = exec.reap_completions(&[
        Completion::for_key(first_key, Ok(20), CompletionFlags::MORE),
        Completion::for_key(first_key, Ok(21), CompletionFlags::MORE),
        Completion::for_key(first_key, Ok(22), CompletionFlags::MORE),
    ]);
    let _ = exec.poll_ready_tasks(1);
    check(acc_count.get() == 3, 403)?;

    let _ = exec.reap_completions(&[Completion::for_key(
        first_key,
        Ok(23),
        CompletionFlags::NONE,
    )]);
    let _ = exec.poll_ready_tasks(4);
    let _ = exec.flush_staged_io(4, |v| acc_key = Some(v.key));
    let second_key = acc_key.take().ok_or(404)?;
    check(acc_count.get() == 4 && second_key != first_key, 405)?;

    let _ = exec.reap_completions(&[Completion::for_key(
        second_key,
        Err(OsError::bad_handle()),
        CompletionFlags::NONE,
    )]);
    let _ = exec.poll_ready_tasks(4);
    check(acc_count.get() == 4, 406)?;

    // 7. M3 & M7: `SemaphorePermit::forget_permits` invalidates oversized waiter (`EINVAL`) + `LocalChannel` spurious-wake FIFO!
    let sem_f = arena.carve_semaphore(4, 8).map_err(|_| 214)?;
    let p_hold = sem_f.try_acquire(3).ok_or(215)?; // 1 available, 3 held (total = 4)
    let big_res_ref = &forget_big_res;
    let small_ok_ref = &forget_small_ok;
    ctx.spawn(async move {
        big_res_ref.set(sem_f.acquire(ctx, 4, None).await.err());
    })
    .map_err(|_| 216)?
    .detach();
    ctx.spawn(async move {
        if sem_f.acquire(ctx, 1, None).await.is_ok() {
            small_ok_ref.set(true);
        }
    })
    .map_err(|_| 217)?
    .detach();
    let _ = exec.poll_ready_tasks(8);

    check(
        forget_big_res.get().is_none() && !forget_small_ok.get(),
        218,
    )?;

    // Permanently forget `p_hold`'s 3 permits (`new_total == 1 < 4`): head waiter needing 4 fails
    // immediately with `EINVAL`, and `drain_satisfiable_head` grants the 1 available permit to the second waiter!
    p_hold.forget_permits();
    let _ = exec.poll_ready_tasks(8);
    check(
        matches!(forget_big_res.get(), Some(e) if e.kind() == ErrorKind::InvalidInput)
            && forget_small_ok.get(),
        220,
    )?;

    let chan_f = arena.carve_local_channel::<u32>(2, 8).map_err(|_| 221)?;
    let cf_ref = &chan_fifo_first;
    let tail_waker_ref = &second_waiter_waker;
    // Receiver 1 (head)
    ctx.spawn(async move {
        if let Ok(Some(v)) = chan_f.recv(ctx, None).await
            && cf_ref.get() == 0
        {
            cf_ref.set(100 + v);
        }
    })
    .map_err(|_| 222)?
    .detach();
    // Receiver 2 (tail — captures its waker so we can spuriously wake it before Receiver 1 runs!)
    ctx.spawn(async move {
        let mut captured = false;
        let mut recv_fut = core::pin::pin!(chan_f.recv(ctx, None));
        let out = poll_fn(|cx| {
            if !captured {
                captured = true;
                tail_waker_ref.set(Some(cx.waker().clone()));
            }

            recv_fut.as_mut().poll(cx)
        })
        .await;

        if let Ok(Some(v)) = out
            && cf_ref.get() == 0
        {
            cf_ref.set(200 + v);
        }
    })
    .map_err(|_| 223)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    // Push 1 item into `ring` WITHOUT notifying via `send`? Wait: `try_send` notifies Receiver 1 (head).
    // Even if Receiver 2's external waker is fired FIRST and polled when Receiver 1 hasn't popped yet,
    // Receiver 2 (`notified == false`) MUST NOT steal the item ahead of Receiver 1!
    chan_f.try_send(7).map_err(|_| 224)?;
    if let Some(w2) = second_waiter_waker.take() {
        w2.wake();
    }

    let _ = exec.poll_ready_tasks(8);
    check(chan_fifo_first.get() == 107, 225)?;
    chan_f.close();
    let _ = exec.poll_ready_tasks(8);

    drop(exec);
    Ok(())
}

fn test_adversarial_sp1_hard_crash_c4a(map: &mut MemoryMap) -> Result<(), i32> {
    let mut arena = map.arena();
    // 8. C4a: `Waker` outliving `prepare_hard_crash_forget` + `Scratch` memory overwrite (`0xAA`) is 100% UAF-free!
    let c4a_bytes = if cfg!(miri) { 64 * 1024 } else { 512 * 1024 };
    let mut crash_scratch = arena
        .carve_scratch(c4a_bytes, Align::PAGE_4K)
        .map_err(|_| 226)?;
    let leaked_crash_waker: Cell<Option<core::task::Waker>> = Cell::new(None);

    {
        let mut sc = crash_scratch.scope();
        let mut c_cfg = ShardConfig::new(ShardId::new(9), Seed::from_u64(0x9999));
        c_cfg.max_tasks = 16;
        c_cfg.max_scopes = 4;
        c_cfg.max_timers = 8;
        c_cfg.max_inflight_io = 8;
        c_cfg.inline_slabs = InlineSlabConfig::new(8, 2, 1);
        c_cfg.register_debug_root = false;
        let mut c_exec = sc.carve_shard_executor(c_cfg).map_err(|_| 227)?;
        let c_ctx = c_exec.ctx();
        let lw_ref = &leaked_crash_waker;
        c_ctx
            .spawn(async move {
                poll_fn(|cx| {
                    lw_ref.set(Some(cx.waker().clone()));
                    Poll::<()>::Pending
                })
                .await;
            })
            .map_err(|_| 228)?
            .detach();
        let _ = c_exec.poll_ready_tasks(4);
        c_exec.prepare_hard_crash_forget();
        core::mem::forget(c_exec);
    }

    // Overwrite the entire rewound scratch memory with `0xAA` to detonate any dangling arena pointer!
    {
        let mut sc2 = crash_scratch.scope();
        let poison_len = if cfg!(miri) { 24 * 1024 } else { 256 * 1024 };
        let poison = sc2.alloc_copied(poison_len, 0xAAu8).map_err(|_| 229)?;
        let _ = core::hint::black_box(poison);
    }

    let survivor_waker = leaked_crash_waker.take().ok_or(230)?;
    let cloned_after_crash = survivor_waker.clone();
    cloned_after_crash.wake_by_ref();
    survivor_waker.wake();

    Ok(())
}

/// I/O deadlines have their own timer slots, and a deadline that finds no slot still expires.
fn test_timer_budgets(map: &mut MemoryMap) -> Result<(), i32> {
    const IO_OPS: u32 = 6;
    let io_timeouts = Cell::new(0u32);
    let sleep_err: Cell<Option<ErrorKind>> = Cell::new(None);
    let sem_err: Cell<Option<ErrorKind>> = Cell::new(None);
    let mtx_err: Cell<Option<ErrorKind>> = Cell::new(None);
    let release = Cell::new(false);

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0x7133));
    cfg.max_tasks = 16;
    cfg.max_scopes = 4;
    cfg.max_timers = 2;
    cfg.max_inflight_io = 8;
    cfg.inline_slabs = InlineSlabConfig::new(12, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 300)?;
    let ctx = exec.ctx();
    let sem = arena.carve_semaphore(1, 8).map_err(|_| 301)?;
    let mtx = arena.carve_local_mutex(0u64, 8).map_err(|_| 301)?;

    // 1. Six I/O deadlines on a shard with two task timers: every one is armed and fires.
    let io_ref = &io_timeouts;
    for i in 0..IO_OPS {
        ctx.spawn(async move {
            let dl = ctx.deadline_in(Duration::from_millis_saturating(5));
            let handle = RawIoHandle::Virtual {
                id: 40 + i,
                generation: 1,
            };

            if let Err(e) = ctx.poll_ready(handle, Interest::READABLE, Some(dl)).await
                && e.kind() == ErrorKind::TimedOut
            {
                io_ref.set(io_ref.get() + 1);
            }
        })
        .map_err(|_| 302)?
        .detach();
    }

    let _ = exec.poll_ready_tasks(32);
    check(io_timeouts.get() == 0, 303)?;
    check(
        exec.advance_time(Instant::from_nanos(5_000_000)) == IO_OPS as usize,
        304,
    )?;
    let _ = exec.poll_ready_tasks(32);
    check(io_timeouts.get() == IO_OPS, 305)?;

    // 2. Two long sleeps take both task timers; a third sleep is refused.
    let h_a = ctx
        .spawn(async move {
            let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
        })
        .map_err(|_| 306)?;
    let h_b = ctx
        .spawn(async move {
            let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
        })
        .map_err(|_| 306)?;
    let _ = exec.poll_ready_tasks(8);

    let sleep_ref = &sleep_err;
    ctx.spawn(async move {
        if let Err(e) = ctx.sleep(Duration::from_millis_saturating(1)).await {
            sleep_ref.set(Some(e.kind()));
        }
    })
    .map_err(|_| 307)?
    .detach();

    // 3. Waits with a deadline find no timer slot, yet time out once the clock passes it.
    let release_ref = &release;
    ctx.spawn(async move {
        let _permit = sem.acquire(ctx, 1, None).await.ok();
        let _guard = mtx.lock(ctx, None).await.ok();
        while !release_ref.get() {
            ctx.yield_now().await;
        }
    })
    .map_err(|_| 308)?
    .detach();
    let _ = exec.poll_ready_tasks(8);

    let sem_ref = &sem_err;
    ctx.spawn(async move {
        let dl = ctx.deadline_in(Duration::from_millis_saturating(5));
        if let Err(e) = sem.acquire(ctx, 1, Some(dl)).await {
            sem_ref.set(Some(e.kind()));
        }
    })
    .map_err(|_| 309)?
    .detach();

    let mtx_ref = &mtx_err;
    ctx.spawn(async move {
        let dl = ctx.deadline_in(Duration::from_millis_saturating(5));
        if let Err(e) = mtx.lock(ctx, Some(dl)).await {
            mtx_ref.set(Some(e.kind()));
        }
    })
    .map_err(|_| 309)?
    .detach();

    let _ = exec.poll_ready_tasks(64);
    check(sleep_err.get() == Some(ErrorKind::OutOfMemory), 310)?;
    check(sem_err.get().is_none() && mtx_err.get().is_none(), 311)?;

    check(exec.advance_time(Instant::from_nanos(10_000_000)) == 0, 312)?;
    let _ = exec.poll_ready_tasks(64);
    check(sem_err.get() == Some(ErrorKind::TimedOut), 313)?;
    check(mtx_err.get() == Some(ErrorKind::TimedOut), 314)?;

    release.set(true);
    let _ = h_a.cancel();
    let _ = h_b.cancel();
    let _ = exec.poll_ready_tasks(64);
    check(ctx.active_tasks() == 0, 315)
}

/// Admissions wait their turn behind earlier ones; completions for work in progress do not.
#[allow(clippy::too_many_lines)]
fn test_admission(map: &mut MemoryMap) -> Result<(), i32> {
    const fn ms(n: u64) -> Instant {
        Instant::from_nanos(n * 1_000_000)
    }

    struct Log {
        items: [Cell<u32>; 32],
        len: Cell<usize>,
    }

    impl Log {
        fn push(&self, v: u32) {
            if let Some(slot) = self.items.get(self.len.get()) {
                slot.set(v);
                self.len.set(self.len.get() + 1);
            }
        }

        fn at(&self, i: usize) -> Option<u32> {
            self.items
                .get(i)
                .filter(|_| i < self.len.get())
                .map(Cell::get)
        }

        /// Entries `from..` are exactly `want`, in any order.
        fn tail_is(&self, from: usize, want: &[u32]) -> bool {
            self.len.get() == from + want.len()
                && want
                    .iter()
                    .all(|w| (from..self.len.get()).any(|i| self.at(i) == Some(*w)))
        }
    }

    let log = Log {
        items: [const { Cell::new(0) }; 32],
        len: Cell::new(0),
    };
    let log = &log;

    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0xad31));
    cfg.max_tasks = 16;
    cfg.max_scopes = 1;
    cfg.max_timers = 1;
    cfg.max_inflight_io = 16;
    cfg.admit_per_tick = 4;
    cfg.inline_slabs = InlineSlabConfig::new(16, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 600)?;
    let ctx = exec.ctx();

    // Spawns a task that waits in `role`, then logs `id` (plus 100 unless the wait succeeded).
    // Returns the key of the operation it staged.
    let waiter = |exec: &mut ShardExecutor<'_>,
                  id: u32,
                  role: IoRole,
                  deadline: Option<Deadline>|
     -> Result<carbyne_collections::SlotKey, i32> {
        ctx.spawn(async move {
            let handle = RawIoHandle::Virtual { id, generation: 1 };
            let res = ctx
                .poll_ready_as(handle, Interest::READABLE, role, deadline)
                .await;
            log.push(if res == Ok(7) { id } else { id + 100 });
        })
        .map_err(|_| 601)?
        .detach();
        let _ = exec.poll_ready_tasks(16);
        let mut key = None;
        let _ = exec.flush_staged_io(16, |v| key = Some(v.key));
        key.ok_or(602)
    };
    let done = |key| Completion::for_key(key, Ok(7), CompletionFlags::NONE);

    // 1. A tick handles admissions in arrival order up to its budget and queues the rest.
    let mut cqes = [Completion::new(0, Ok(0), CompletionFlags::NONE); 8];
    for (id, cqe) in (0u32..).zip(cqes.iter_mut()) {
        *cqe = done(waiter(&mut exec, id, IoRole::Admit, None)?);
    }

    check(exec.reap_completions(&cqes) == 8, 603)?;
    check(exec.deferred_completions() == 4, 604)?;
    check(ctx.admission_backlog() == 4, 605)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(0, &[0, 1, 2, 3]), 606)?;

    // The budget is spent, so this tick lets in only the floor: one admission, the oldest.
    check(exec.admit_completions() == 1, 607)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(4, &[4]), 608)?;

    // 2. With admissions waiting, a new one queues behind them even though this tick has
    // budget left. A completion for work in progress is handled at once and spends budget.
    let late = done(waiter(&mut exec, 8, IoRole::Admit, None)?);
    let busy = done(waiter(&mut exec, 9, IoRole::Continue, None)?);
    check(exec.reap_completions(&[late, busy]) == 2, 609)?;
    check(exec.deferred_completions() == 4, 610)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(5, &[9]), 611)?;

    check(exec.admit_completions() == 3, 612)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(6, &[5, 6, 7]), 613)?;
    check(exec.admit_completions() == 1, 614)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(9, &[8]), 615)?;
    check(
        exec.admit_completions() == 0 && exec.deferred_completions() == 0,
        616,
    )?;

    // A held tick queues an admission it would otherwise have handled in order.
    exec.hold_admissions();
    let held = done(waiter(&mut exec, 40, IoRole::Admit, None)?);
    check(exec.reap_completions(&[held]) == 1, 650)?;
    check(exec.deferred_completions() == 1, 651)?;
    check(ctx.admissions_waited() == 6, 655)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(10, &[]), 652)?;
    check(exec.admit_completions() == 1, 653)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(10, &[40]), 654)?;

    // 3. A deadline that passes while the completion waits does not lose its result.
    let mut cqes = [Completion::new(0, Ok(0), CompletionFlags::NONE); 5];
    for (id, cqe) in (10u32..).zip(cqes.iter_mut()) {
        let deadline = (id == 14).then(|| Deadline::at(ms(10)));
        *cqe = done(waiter(&mut exec, id, IoRole::Admit, deadline)?);
    }

    check(exec.reap_completions(&cqes) == 5, 617)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(11, &[10, 11, 12, 13]), 618)?;
    check(exec.advance_time(ms(10)) == 1, 619)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(11, &[10, 11, 12, 13]), 620)?;
    check(exec.admit_completions() == 1, 621)?;
    let _ = exec.poll_ready_tasks(16);
    check(log.tail_is(15, &[14]), 622)?;
    while exec.pop_cancel_request().is_some() {}

    // 4. A completion whose task is gone still frees its operation once it is let in.
    let _ = exec.admit_completions();
    let mut cqes = [Completion::new(0, Ok(0), CompletionFlags::NONE); 5];
    for (id, cqe) in (15u32..).zip(cqes.iter_mut()) {
        *cqe = done(waiter(&mut exec, id, IoRole::Admit, None)?);
    }

    check(exec.reap_completions(&cqes) == 5, 623)?;
    check(exec.deferred_completions() == 1, 624)?;
    exec.cancel_all_tasks_for_shutdown();
    check(exec.inflight_or_zombie_io() == 1, 625)?;
    check(exec.admit_all_completions() == 1, 626)?;
    check(exec.inflight_or_zombie_io() == 0, 627)?;
    check(log.len.get() == 16, 628)?;
    drop(exec);

    // 5. A full queue hands its oldest admission over early, so order is kept.
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0xad32));
    cfg.max_tasks = 4;
    cfg.max_scopes = 1;
    cfg.max_timers = 1;
    cfg.max_inflight_io = 4;
    cfg.admit_per_tick = 1;
    cfg.inline_slabs = InlineSlabConfig::new(4, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 630)?;
    let ctx = exec.ctx();
    let listener = TcpListenerCap::from_raw(RawIoHandle::Virtual {
        id: 90,
        generation: 1,
    });
    let from = log.len.get();
    ctx.spawn(async move {
        let mut incoming = ctx.accept_stream(&listener);
        for _ in 0..7 {
            if let Ok(conn) = incoming.next(None).await
                && let RawIoHandle::Virtual { id, .. } = conn.raw_handle()
            {
                log.push(id);
            }
        }
    })
    .map_err(|_| 631)?
    .detach();
    let _ = exec.poll_ready_tasks(4);
    let mut key = None;
    let _ = exec.flush_staged_io(4, |v| key = Some(v.key));
    let key = key.ok_or(632)?;

    let mut cqes = [Completion::new(0, Ok(0), CompletionFlags::NONE); 7];
    for (id, cqe) in (20u16..).zip(cqes.iter_mut()) {
        let packed = RawIoHandle::pack_virtual_u32(id, 1);
        *cqe = Completion::for_key(key, Ok(packed), CompletionFlags::MORE);
    }

    // One is handled in order, four fit the queue, and the last two each push one out.
    check(exec.reap_completions(&cqes) == 7, 633)?;
    check(exec.deferred_completions() == 4, 634)?;
    let _ = exec.poll_ready_tasks(4);
    check(
        log.len.get() == from + 3
            && log.at(from) == Some(20)
            && log.at(from + 1) == Some(21)
            && log.at(from + 2) == Some(22),
        635,
    )?;
    check(exec.admit_all_completions() == 4, 636)?;
    let _ = exec.poll_ready_tasks(4);
    check(
        log.len.get() == from + 7
            && log.at(from + 3) == Some(23)
            && log.at(from + 4) == Some(24)
            && log.at(from + 5) == Some(25)
            && log.at(from + 6) == Some(26),
        637,
    )?;
    exec.cancel_all_tasks_for_shutdown();
    drop(exec);

    // 6. A budget of zero turns admission control off.
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0xad33));
    cfg.max_tasks = 4;
    cfg.max_scopes = 1;
    cfg.max_timers = 1;
    cfg.max_inflight_io = 4;
    cfg.admit_per_tick = 0;
    cfg.inline_slabs = InlineSlabConfig::new(4, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 640)?;
    let ctx = exec.ctx();
    let from = log.len.get();
    let mut cqes = [Completion::new(0, Ok(0), CompletionFlags::NONE); 3];
    for (id, cqe) in (30u32..).zip(cqes.iter_mut()) {
        ctx.spawn(async move {
            let handle = RawIoHandle::Virtual { id, generation: 1 };
            let res = ctx
                .poll_ready_as(handle, Interest::READABLE, IoRole::Admit, None)
                .await;
            log.push(if res == Ok(7) { id } else { id + 100 });
        })
        .map_err(|_| 641)?
        .detach();
        let _ = exec.poll_ready_tasks(4);
        let mut key = None;
        let _ = exec.flush_staged_io(4, |v| key = Some(v.key));
        *cqe = done(key.ok_or(642)?);
    }

    check(exec.reap_completions(&cqes) == 3, 643)?;
    check(exec.deferred_completions() == 0, 644)?;
    check(exec.admit_completions() == 0, 645)?;
    let _ = exec.poll_ready_tasks(4);
    check(log.tail_is(from, &[30, 31, 32]), 646)?;
    drop(exec);

    // 7. A waiting completion keeps where it came from: the kernel's has its read length
    // committed when it is let in, and one from anywhere else does not.
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0xad34));
    cfg.max_tasks = 4;
    cfg.max_scopes = 1;
    cfg.max_timers = 1;
    cfg.max_inflight_io = 4;
    cfg.admit_per_tick = 4;
    cfg.inline_slabs = InlineSlabConfig::new(4, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 660)?;
    let ctx = exec.ctx();
    let pool_val = arena
        .carve_io_pool(IoPoolConfig::page_4k(2, 4096))
        .map_err(|_| 661)?;
    let pool: &carbyne_io::IoPool<'_> = arena.alloc_val(pool_val).map_err(|_| 661)?;
    let from = log.len.get();
    let mut keys = [None; 2];
    for (id, key) in (50u32..).zip(keys.iter_mut()) {
        // The bytes a completion will report are written here, as the kernel would.
        let mut buf = pool.acquire_one().ok_or(662)?;
        buf.put_slice(&[7; 5]).map_err(|_| 662)?;
        ctx.spawn(async move {
            let conn = TcpConn::from_raw(RawIoHandle::Virtual { id, generation: 1 });
            let (res, buf) = ctx.recv_up_to_as(&conn, buf, 5, IoRole::Admit, None).await;
            // An uncommitted read is refused, since its bytes cannot be trusted.
            let len = u32::try_from(buf.len()).unwrap_or(8);
            log.push(id * 10 + if res == Ok(5) { len } else { 9 });
        })
        .map_err(|_| 663)?
        .detach();
        let _ = exec.poll_ready_tasks(4);
        let _ = exec.flush_staged_io(4, |v| *key = Some(v.key));
    }

    let from_kernel = Completion::for_key(keys[0].ok_or(664)?, Ok(5), CompletionFlags::NONE);
    let from_driver = Completion::for_key(keys[1].ok_or(664)?, Ok(5), CompletionFlags::NONE);
    exec.hold_admissions();
    // SAFETY: the five bytes this completion reports were written into its buffer above.
    #[allow(unsafe_code)]
    let reaped = unsafe { exec.reap_kernel_completions(&[from_kernel]) };
    check(
        reaped == 1 && exec.reap_completions(&[from_driver]) == 1,
        665,
    )?;
    check(exec.deferred_completions() == 2, 666)?;
    check(exec.admit_all_completions() == 2, 667)?;
    let _ = exec.poll_ready_tasks(4);
    check(log.tail_is(from, &[505, 519]), 668)?;

    Ok(())
}

/// A task's I/O deadlines share one alarm, and each still expires on time.
fn test_task_alarm(map: &mut MemoryMap) -> Result<(), i32> {
    const fn ms(n: u64) -> Instant {
        Instant::from_nanos(n * 1_000_000)
    }

    let stage = Cell::new(0u32);
    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(1), Seed::from_u64(0x7134));
    cfg.max_tasks = 4;
    cfg.max_scopes = 1;
    cfg.max_timers = 1;
    cfg.max_inflight_io = 4;
    cfg.inline_slabs = InlineSlabConfig::new(4, 2, 2);
    let mut exec = arena.carve_shard_executor(cfg).map_err(|_| 400)?;
    let ctx = exec.ctx();

    let wait = move |id: u32, until_ms: u64| {
        let handle = RawIoHandle::Virtual { id, generation: 1 };
        ctx.poll_ready(handle, Interest::READABLE, Some(Deadline::at(ms(until_ms))))
    };
    let timed_out =
        |res: Result<u32, OsError>| matches!(res, Err(e) if e.kind() == ErrorKind::TimedOut);

    let st = &stage;
    ctx.spawn(async move {
        // Completes, leaving the alarm armed for 50 ms.
        if wait(60, 50).await.is_ok() {
            st.set(1);
        }

        // A deadline before the alarm moves it earlier.
        if timed_out(wait(61, 10).await) {
            st.set(2);
        }

        // Completes, leaving the alarm armed for 80 ms.
        if wait(62, 80).await.is_ok() {
            st.set(3);
        }

        // A deadline after the alarm: the alarm fires first, then is armed again.
        if timed_out(wait(63, 200).await) {
            st.set(4);
        }

        // Completes; the task ends with its alarm armed for 500 ms.
        if wait(64, 500).await.is_ok() {
            st.set(5);
        }
    })
    .map_err(|_| 401)?
    .detach();

    let complete_staged = |exec: &mut ShardExecutor<'_>| -> Result<(), i32> {
        let mut key = None;
        let _ = exec.flush_staged_io(8, |v| key = Some(v.key));
        let cqe = Completion::for_key(key.ok_or(402)?, Ok(1), CompletionFlags::NONE);
        let _ = exec.reap_completions(&[cqe]);
        let _ = exec.poll_ready_tasks(8);
        Ok(())
    };

    let _ = exec.poll_ready_tasks(8);
    complete_staged(&mut exec)?;
    check(stage.get() == 1, 403)?;

    check(exec.advance_time(ms(9)) == 0, 404)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 1, 405)?;
    check(exec.advance_time(ms(10)) == 1, 406)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 2, 407)?;

    complete_staged(&mut exec)?;
    check(stage.get() == 3, 408)?;

    check(exec.advance_time(ms(80)) == 1, 409)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 3, 410)?;
    check(exec.advance_time(ms(199)) == 0, 411)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 3, 412)?;
    check(exec.advance_time(ms(200)) == 1, 413)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 4, 414)?;

    complete_staged(&mut exec)?;
    check(stage.get() == 5 && ctx.active_tasks() == 0, 415)?;

    // The next task takes the same slot. The alarm left there is not its own, so it arms
    // one for its deadline, whether that is earlier or later.
    ctx.spawn(async move {
        if timed_out(wait(65, 300).await) {
            st.set(6);
        }
    })
    .map_err(|_| 416)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    check(exec.advance_time(ms(300)) == 1, 417)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 6 && ctx.active_tasks() == 0, 418)?;
    check(exec.advance_time(ms(500)) == 0, 419)?;

    ctx.spawn(async move {
        if wait(66, 600).await.is_ok() {
            st.set(7);
        }
    })
    .map_err(|_| 420)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    complete_staged(&mut exec)?;
    check(stage.get() == 7 && ctx.active_tasks() == 0, 421)?;

    ctx.spawn(async move {
        if timed_out(wait(67, 900).await) {
            st.set(8);
        }
    })
    .map_err(|_| 422)?
    .detach();
    let _ = exec.poll_ready_tasks(8);
    check(exec.advance_time(ms(600)) == 0, 423)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 7, 424)?;
    check(exec.advance_time(ms(900)) == 1, 425)?;
    let _ = exec.poll_ready_tasks(8);
    check(stage.get() == 8 && ctx.active_tasks() == 0, 426)
}

#[cfg(not(miri))]
#[inline(never)]
#[allow(clippy::large_stack_arrays)]
fn prewarm_stack() {
    let mut scratch = [0u8; 65536];
    for b in scratch.iter_mut().step_by(4096) {
        *b = 1;
    }

    let _ = core::hint::black_box(&scratch);
}

fn run_all(args: ProcessArgs) -> Result<(), i32> {
    #[cfg(not(miri))]
    prewarm_stack();

    let cfg = MapConfig {
        page_size: args.page_size(),
        min_align: Align::PAGE_4K,
        guard: GuardPolicy::Pages(1),
        huge_pages: HugePagePolicy::Transparent,
        prefault: PrefaultPolicy::PopulateWrite,
        lock_in_ram: false,
        exclude_core_dump: true,
    };

    let runner = carbyne_prop::PropRunner::new(args, "carbyne-runtime", "rt_executor_suite");

    #[cfg(miri)]
    {
        let mut part: u8 = 0;
        for arg in args.args().skip(1) {
            match arg {
                b"--miri-part=1" => part = 1,
                b"--miri-part=2" => part = 2,
                b"--miri-part=3" => part = 3,
                b"--miri-part=4" => part = 4,
                b"--miri-part=5" => part = 5,
                b"--miri-part=6" => part = 6,
                b"--miri-part=7" => part = 7,
                b"--miri-part=8" => part = 8,
                _ => {}
            }
        }

        // Fresh MemoryMap per sub-test prevents Tree Borrows from accumulating dead borrow tags
        // across unrelated sub-suites on one long-lived allocation.
        let run_fresh =
            |bytes: usize, f: fn(&mut MemoryMap) -> Result<(), i32>| -> Result<(), i32> {
                let mut m = MemoryMap::with_config(bytes, cfg).map_err(|_| 1)?;
                f(&mut m)
            };

        if part == 0 || part == 1 {
            run_fresh(192 * 1024, test_slabs_pinning_and_pool)?;
        }

        if part == 0 || part == 2 {
            run_fresh(256 * 1024, test_scopes_combinators_and_dma_deadlines)?;
        }

        if part == 0 || part == 3 {
            run_fresh(256 * 1024, test_qos_anti_starvation)?;
        }

        if part == 0 || part == 4 {
            let mut m = MemoryMap::with_config(256 * 1024, cfg).map_err(|_| 1)?;
            test_sync_primitives_and_fuzz(&mut m, &runner)?;
            run_fresh(128 * 1024, test_timer_budgets)?;
            run_fresh(128 * 1024, test_task_alarm)?;
            run_fresh(256 * 1024, test_admission)?;
        }

        if part == 0 || part == 5 {
            run_fresh(256 * 1024, test_wakers_debug_root_and_hard_crash)?;
        }

        if part == 0 || part == 6 {
            run_fresh(256 * 1024, test_nursery_and_stationary_fifo_invariants)?;
        }

        if part == 0 || part == 7 {
            run_fresh(384 * 1024, test_adversarial_sp1_gauntlet)?;
        }

        if part == 0 || part == 8 {
            run_fresh(128 * 1024, test_adversarial_sp1_hard_crash_c4a)?;
        }
    }

    #[cfg(not(miri))]
    {
        let mut map = MemoryMap::with_config(8 * 1024 * 1024, cfg).map_err(|_| 1)?;
        // Warm `__TEXT` pages of this freshly-linked binary before measuring steady-state faults.
        let run_pass = |map: &mut MemoryMap| -> Result<(), i32> {
            test_slabs_pinning_and_pool(map)?;
            test_scopes_combinators_and_dma_deadlines(map)?;
            test_qos_anti_starvation(map)?;
            test_sync_primitives_and_fuzz(map, &runner)?;
            test_timer_budgets(map)?;
            test_task_alarm(map)?;
            test_admission(map)?;
            test_wakers_debug_root_and_hard_crash(map)?;
            test_nursery_and_stationary_fifo_invariants(map)?;
            test_adversarial_sp1_gauntlet(map)?;
            test_adversarial_sp1_hard_crash_c4a(map)?;
            Ok(())
        };
        run_pass(&mut map)?;

        let pf_before = carbyne_sys::page_fault_counts().map_err(|_| 2)?;
        run_pass(&mut map)?;
        let pf_after = carbyne_sys::page_fault_counts().map_err(|_| 3)?;
        check(pf_after.major == pf_before.major, 4)?;
    }

    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    if let Err(code) = run_all(args) {
        return carbyne_prop::fail_status("rt_executor_suite", code);
    }

    if carbyne_sys::write_stdout_all(b"rt_executor_suite ok\n").is_err() {
        return 99;
    }

    0
}
