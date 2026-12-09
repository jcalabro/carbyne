//! Portable exhaustive formal Dekker `SeqCst` sleep/wake DFS proofs plus portable OS thread,
//! `os::wait`, `WaitBarrier`, `TopologyMap`, and multi-threaded `SmpMesh` tests (Linux & Darwin).

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use carbyne_alloc::MemoryMap;
use carbyne_io::ShardId;
use carbyne_runtime::sync::smp::SmpMesh;
use carbyne_runtime::thread::{
    DEFAULT_THREAD_STACK_BYTES, MIN_THREAD_STACK_BYTES, ThreadConfig, ThreadStack,
    scope as thread_scope, spawn as spawn_on,
};
use carbyne_sys::os::topology::{TopologyConfig, discover as discover_topology};
use carbyne_sys::os::wait::{WaitBarrier, wait_on_u32, wake_all, wake_one};
use carbyne_sys::{ErrorKind, ProcessArgs};
use carbyne_time::Duration;

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"smp_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
}

#[cfg(not(miri))]
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct FormalState {
    tail_a: u8,
    tail_c: u8,
    mask: u8,
    sleep_state: u8, // 0 = AWAKE, 1 = SLEEPING, 2 = WAKING
    wake_triggered: bool,
    b_drained_a: bool,
    b_drained_c: bool,
    b_parked: bool,
    b_aborted: bool,
    pc_a: u8,
    pc_c: u8,
    pc_b: u8,
    a_saw_sleeping: bool,
    c_saw_sleeping: bool,
}

#[cfg(not(miri))]
fn step_formal_dfs(st: FormalState, explored: &mut u64) {
    let a_done = st.pc_a >= 4;
    let c_done = st.pc_c >= 4;
    let b_done = st.pc_b >= 5;

    if a_done && c_done && b_done {
        *explored = explored.wrapping_add(1);
        let has_undrained =
            (!st.b_drained_a && st.tail_a == 1) || (!st.b_drained_c && st.tail_c == 1);
        if st.b_parked && has_undrained && !st.wake_triggered {
            fail(10, b"formal Dekker model found lost wakeup interleaving!");
        }

        return;
    }

    if !a_done {
        let mut next = st;
        match st.pc_a {
            0 => next.tail_a = 1,
            1 => next.mask |= 0b01,
            2 => next.a_saw_sleeping = next.sleep_state == 1,
            3 if next.a_saw_sleeping && next.sleep_state == 1 => {
                next.sleep_state = 2;
                next.wake_triggered = true;
            }
            _ => {}
        }

        next.pc_a += 1;
        step_formal_dfs(next, explored);
    }

    if !c_done {
        let mut next = st;
        match st.pc_c {
            0 => next.tail_c = 1,
            1 => next.mask |= 0b10,
            2 => next.c_saw_sleeping = next.sleep_state == 1,
            3 if next.c_saw_sleeping && next.sleep_state == 1 => {
                next.sleep_state = 2;
                next.wake_triggered = true;
            }
            _ => {}
        }

        next.pc_c += 1;
        step_formal_dfs(next, explored);
    }

    if !b_done {
        let mut next = st;
        match st.pc_b {
            0 => {
                next.mask = 0;
            }
            1 => {
                if next.tail_a == 1 {
                    next.b_drained_a = true;
                }

                if next.tail_c == 1 {
                    next.b_drained_c = true;
                }

                if next.b_drained_a && next.b_drained_c {
                    next.b_aborted = true;
                    next.pc_b = 5;
                    step_formal_dfs(next, explored);
                    return;
                }
            }
            2 => {
                if next.mask != 0 {
                    next.b_aborted = true;
                    next.pc_b = 5;
                    step_formal_dfs(next, explored);
                    return;
                }
            }
            3 => {
                next.sleep_state = 1;
            }
            4 => {
                if next.mask != 0 {
                    next.sleep_state = 0;
                    next.b_aborted = true;
                } else {
                    next.b_parked = true;
                }
            }
            _ => {}
        }

        next.pc_b += 1;
        step_formal_dfs(next, explored);
    }
}

#[cfg(not(miri))]
fn verify_formal_dekker_exhaustively() {
    let init = FormalState {
        tail_a: 0,
        tail_c: 0,
        mask: 0,
        sleep_state: 0,
        wake_triggered: false,
        b_drained_a: false,
        b_drained_c: false,
        b_parked: false,
        b_aborted: false,
        pc_a: 0,
        pc_c: 0,
        pc_b: 0,
        a_saw_sleeping: false,
        c_saw_sleeping: false,
    };

    let mut schedules = 0u64;
    step_formal_dfs(init, &mut schedules);
    if schedules < 10_000 {
        fail(
            11,
            b"expected >10,000 explored formal 3-thread Dekker schedules",
        );
    }

    verify_formal_multi_msg_fastpath();
}

#[cfg(not(miri))]
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct FastPathState {
    tail_a: u8,
    drained_a: u8,
    mask: u8,
    sleep_state: u8,
    wake_triggered: bool,
    b_parked: bool,
    pc_a: u8,
    pc_b: u8,
    a_saw_bit_set: bool,
    a_saw_sleeping: bool,
}

#[cfg(not(miri))]
fn step_fastpath_dfs(st: FastPathState, explored: &mut u64) {
    let a_done = st.pc_a >= 9;
    let b_done = st.pc_b >= 5;
    if a_done && b_done {
        *explored = explored.wrapping_add(1);
        if st.b_parked && st.drained_a < st.tail_a && !st.wake_triggered {
            fail(
                15,
                b"formal multi-msg fastpath model found lost wakeup interleaving!",
            );
        }

        return;
    }

    if !a_done {
        let mut next = st;
        match st.pc_a {
            0 => next.tail_a = 1,
            1 | 5 => next.a_saw_bit_set = (next.mask & 1) != 0,
            2 => {
                if !next.a_saw_bit_set {
                    next.mask |= 1;
                }
            }
            3 => {
                if next.sleep_state == 1 {
                    next.sleep_state = 2;
                    next.wake_triggered = true;
                }
            }
            4 => next.tail_a = 2,
            6 => {
                if !next.a_saw_bit_set || (next.mask & 1) == 0 {
                    next.mask |= 1;
                }
            }
            7 => next.a_saw_sleeping = next.sleep_state == 1,
            8 if next.a_saw_sleeping && next.sleep_state == 1 => {
                next.sleep_state = 2;
                next.wake_triggered = true;
            }
            _ => {}
        }

        next.pc_a += 1;
        step_fastpath_dfs(next, explored);
    }

    if !b_done {
        let mut next = st;
        match st.pc_b {
            0 => next.mask = 0,
            1 => next.drained_a = next.tail_a,
            2 => {
                if next.mask != 0 {
                    next.pc_b = 5;
                    step_fastpath_dfs(next, explored);
                    return;
                }
            }
            3 => next.sleep_state = 1,
            4 => {
                if next.mask != 0 {
                    next.sleep_state = 0;
                } else {
                    next.b_parked = true;
                }
            }
            _ => {}
        }

        next.pc_b += 1;
        step_fastpath_dfs(next, explored);
    }
}

#[cfg(not(miri))]
fn verify_formal_multi_msg_fastpath() {
    let init = FastPathState {
        tail_a: 0,
        drained_a: 0,
        mask: 0,
        sleep_state: 0,
        wake_triggered: false,
        b_parked: false,
        pc_a: 0,
        pc_b: 0,
        a_saw_bit_set: false,
        a_saw_sleeping: false,
    };

    let mut schedules = 0u64;
    step_fastpath_dfs(init, &mut schedules);
    if schedules < 500 {
        fail(16, b"expected >500 explored multi-msg fastpath schedules");
    }
}

fn verify_portable_topology() {
    let topo = discover_topology(TopologyConfig::default());
    if topo.num_shards() == 0 {
        fail(20, b"topology discovered 0 shards");
    }

    if topo.cores_slice().len() != usize::from(topo.num_shards())
        || topo.core_for_shard(ShardId::ZERO).is_none()
    {
        fail(21, b"topology core metadata mismatch");
    }

    if topo.shard_for_hash(0x1234_5678).as_u16() >= topo.num_shards() {
        fail(22, b"topology shard_for_hash out of bounds");
    }
}

static DROP_RAN: AtomicU32 = AtomicU32::new(0);

#[allow(clippy::too_many_lines)]
fn verify_portable_threads_and_wait() {
    let page_size = carbyne_sys::os::mem::page_size();
    if !page_size.is_power_of_two() || page_size < 4096 {
        fail(30, b"invalid OS page_size");
    }

    // 1. Minimal 16 KiB stack (aligned to OS page size, e.g., 16 KiB on macOS arm64) + reuse.
    let Ok(mut stack) = ThreadStack::new(MIN_THREAD_STACK_BYTES, page_size) else {
        fail(31, b"ThreadStack::new(MIN) failed");
    };

    let reuse_iters = if cfg!(miri) { 2u32 } else { 8u32 };
    for iter in 0..reuse_iters {
        let Ok(handle) = spawn_on(stack, ThreadConfig::new(), move || {
            let mut local = [0u8; 512];
            local[0] = (iter & 0xFF) as u8;
            local[511] = ((iter.wrapping_mul(7)) & 0xFF) as u8;
            u32::from(local[0]) + u32::from(local[511]) + iter
        }) else {
            fail(32, b"spawn_on failed");
        };

        let (res, reused_stack) = handle.join_into_stack();
        stack = reused_stack;
        let expected = (iter & 0xFF) + ((iter.wrapping_mul(7)) & 0xFF) + iter;
        if res != Ok(expected) {
            fail(33, b"join_into_stack result mismatch");
        }
    }

    // 2. Dropping JoinHandle without calling join() must synchronously wait before unmapping stack.
    DROP_RAN.store(0, Ordering::SeqCst);
    {
        let Ok(handle) = spawn_on(stack, ThreadConfig::new(), || {
            DROP_RAN.store(42, Ordering::Release);
            99u32
        }) else {
            fail(34, b"spawn_on for drop test failed");
        };

        drop(handle);
    }

    if DROP_RAN.load(Ordering::Acquire) != 42 {
        fail(35, b"JoinHandle::drop returned before child exited");
    }

    // 3. `os::wait` mismatch fast-path, zero-timeout, timed-out, and cross-thread wake_one/wake_all.
    let word = AtomicU32::new(7);
    if wait_on_u32(&word, 99, None).is_err() {
        fail(
            36,
            b"wait_on_u32 value mismatch should return Ok immediately",
        );
    }

    match wait_on_u32(&word, 7, Some(0)) {
        Err(e) if e.kind() == ErrorKind::TimedOut => {}
        _ => fail(37, b"wait_on_u32 zero timeout did not return TimedOut"),
    }

    #[cfg(not(miri))]
    match wait_on_u32(&word, 7, Some(2_000_000)) {
        Err(e) if e.kind() == ErrorKind::TimedOut => {}
        _ => fail(38, b"wait_on_u32 2ms timeout did not return TimedOut"),
    }

    // 4. `thread::scope` borrowing stack locals + `WaitBarrier` + `core::mem::forget(ScopeJoinHandle)`.
    let Ok(mut s0) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(39, b"ThreadStack s0 failed");
    };
    let Ok(mut s1) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(40, b"ThreadStack s1 failed");
    };

    let barrier = WaitBarrier::new(3);
    let wake_flag = AtomicU32::new(0);
    let forgotten_done = AtomicU32::new(0);
    let sum = AtomicU64::new(0);

    thread_scope(|sc| {
        let Ok(h0) = sc.spawn(&mut s0, ThreadConfig::new(), || {
            let _ = barrier.wait();
            while wake_flag.load(Ordering::Acquire) == 0 {
                let _ = wait_on_u32(&wake_flag, 0, None);
            }
            let _ = sum.fetch_add(100, Ordering::AcqRel);
            100u32
        }) else {
            fail(41, b"scope spawn 0 failed");
        };

        let Ok(h1) = sc.spawn(&mut s1, ThreadConfig::new(), || {
            let _ = barrier.wait();
            while wake_flag.load(Ordering::Acquire) == 0 {
                let _ = wait_on_u32(&wake_flag, 0, None);
            }
            forgotten_done.store(1, Ordering::Release);
            let _ = sum.fetch_add(200, Ordering::AcqRel);
            200u32
        }) else {
            fail(42, b"scope spawn 1 failed");
        };

        // Intentionally forget `h1` to prove `thread::scope` still joins it before returning!
        core::mem::forget(h1);

        let _ = barrier.wait();
        wake_flag.store(1, Ordering::Release);
        let _ = wake_all(&wake_flag);

        if h0.join() != Ok(100) {
            fail(43, b"scope h0.join mismatch");
        }
    });

    if forgotten_done.load(Ordering::Acquire) != 1 || sum.load(Ordering::Acquire) != 300 {
        fail(
            44,
            b"thread::scope returned before forgotten child finished",
        );
    }

    // 5. `wake_one` on single waiting thread.
    let Ok(mut sw) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(45, b"ThreadStack sw failed");
    };
    let gate = AtomicU32::new(0);
    let woke = AtomicU32::new(0);
    thread_scope(|sc| {
        let Ok(hw) = sc.spawn(&mut sw, ThreadConfig::new(), || {
            while gate.load(Ordering::Acquire) == 0 {
                let _ = wait_on_u32(&gate, 0, None);
            }
            woke.store(1, Ordering::Release);
        }) else {
            fail(46, b"scope spawn wake_one failed");
        };

        gate.store(1, Ordering::Release);
        let _ = wake_one(&gate);
        if hw.join().is_err() {
            fail(47, b"wake_one worker join failed");
        }
    });

    if woke.load(Ordering::Acquire) != 1 {
        fail(48, b"wake_one worker did not observe gate");
    }
}

#[allow(clippy::too_many_lines)]
fn verify_portable_smp_mesh_multithread(args: &ProcessArgs) {
    let page_size = carbyne_sys::os::mem::page_size();
    let num_shards: u16 = if cfg!(miri) { 2 } else { 4 };
    let msgs_per_peer: u32 = if cfg!(miri) { 16 } else { 256 };

    let Ok(mut map) = MemoryMap::new(1024 * 1024, args) else {
        fail(50, b"MemoryMap for SmpMesh failed");
    };
    let mut arena = map.arena();

    let Ok(mesh) = SmpMesh::<u64>::new_in(&mut arena, num_shards, 64) else {
        fail(51, b"SmpMesh::new_in failed");
    };

    let Ok(mut st0) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(52, b"st0 failed");
    };
    let Ok(mut st1) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(53, b"st1 failed");
    };
    let Ok(mut st2) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(54, b"st2 failed");
    };
    let Ok(mut st3) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
        fail(55, b"st3 failed");
    };

    let total_expected =
        u64::from(num_shards) * u64::from(num_shards.saturating_sub(1)) * u64::from(msgs_per_peer);
    let total_received = AtomicU64::new(0);
    let barrier = WaitBarrier::new(u32::from(num_shards));

    let run_worker = |ep: carbyne_runtime::sync::smp::SmpEndpoint<'_, '_, u64>,
                      barrier: &WaitBarrier,
                      total_received: &AtomicU64| {
        let local = ep.local();
        let me = ep.shard_id().as_u16();
        let n = local.num_shards();
        let expected_rx = usize::from(n.saturating_sub(1)) * (msgs_per_peer as usize);
        let mut sent_per_peer = [0u32; 4];
        let mut rx_count = 0usize;

        let _ = barrier.wait();

        while rx_count < expected_rx
            || (0..n).any(|p| p != me && sent_per_peer[usize::from(p)] < msgs_per_peer)
        {
            let mut progressed = false;

            for peer in 0..n {
                if peer == me {
                    continue;
                }

                let idx = usize::from(peer);
                let mut sent = sent_per_peer[idx];
                while sent < msgs_per_peer {
                    let payload = (u64::from(me) << 32) | u64::from(sent);
                    if local.stage_send(ShardId::new(peer), payload).is_ok() {
                        sent += 1;
                        progressed = true;
                    } else {
                        break;
                    }
                }
                sent_per_peer[idx] = sent;
            }

            if local.flush_staged() > 0 {
                progressed = true;
            }

            for peer in 0..n {
                if peer == me {
                    continue;
                }

                let drained = local.drain_from(ShardId::new(peer), 64, |_val| {
                    rx_count += 1;
                });
                if drained > 0 {
                    progressed = true;
                }
            }

            if !progressed && rx_count < expected_rx {
                ep.park_on_futex(Some(Duration::from_millis_saturating(5)));
            }
        }

        let _ = total_received.fetch_add(rx_count as u64, Ordering::AcqRel);
    };

    let barrier_ref = &barrier;
    let total_ref = &total_received;
    thread_scope(|sc| {
        let stacks = [&mut st0, &mut st1, &mut st2, &mut st3];
        let mut handles = [None, None, None, None];
        for (i, st) in stacks.into_iter().take(usize::from(num_shards)).enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let Some(ep) = mesh.claim_endpoint(ShardId::new(i as u16)) else {
                fail(56, b"claim_endpoint failed");
            };

            let Ok(h) = sc.spawn(st, ThreadConfig::new(), move || {
                run_worker(ep, barrier_ref, total_ref);
            }) else {
                fail(57, b"spawn SMP worker failed");
            };

            handles[i] = Some(h);
        }

        for h in handles.into_iter().flatten() {
            if h.join().is_err() {
                fail(58, b"SMP worker join failed");
            }
        }
    });

    if total_received.load(Ordering::Acquire) != total_expected {
        fail(59, b"SmpMesh lost or duplicated messages across threads");
    }
}

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
#[allow(clippy::too_many_lines)]
fn verify_sharded_runtime_smp_and_accept_balance(args: &ProcessArgs) {
    use carbyne_io::{IoPool, IoPoolConfig, RawIoHandle};
    use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_rand::Seed;
    use carbyne_runtime::{
        OsReactor, OsReactorConfig, ShardConfig, ShardedConfig, ShardedMaps, ShardedRuntime,
        SharedTcpListener, TimerPrecision,
    };
    use carbyne_sys::OsError;
    use carbyne_time::OsClock;

    #[cfg(target_os = "macos")]
    let fds_before = carbyne_sys::os::darwin::open_fd_count().ok();

    let clock = OsClock::from_args(*args);

    // 1. Multi-shard `ShardedRuntime` SMP ping-pong across 4 shards.
    {
        let mut cfg = ShardedConfig::for_args(
            args,
            4,
            Seed::from_u64(0x534D_5034),
            TimerPrecision::Precise,
        );
        cfg.shard_arena_bytes = 2 * 1024 * 1024;
        cfg.io_pool = Some(IoPoolConfig::page_4k(16, 4096));

        let Ok(mut out_map) = MemoryMap::new(64 * 1024, args) else {
            fail(60, b"out_map alloc failed");
        };
        let mut out_arena = out_map.arena();

        let res = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, clock, cfg, |shard| {
            let sid = shard.shard_id().as_u16();
            let n = shard.topology().num_shards();
            let next = ShardId::new((sid + 1) % n);
            let prev = ShardId::new((sid + n - 1) % n);
            let rx_target = 64u64;
            let ctx = shard.reactor().ctx();
            let smp = shard.smp();

            let mut rx_count = 0u64;
            let mut tx_count = 0u64;
            let mut ticks = 0u32;

            while rx_count < rx_target || tx_count < rx_target {
                while tx_count < rx_target {
                    let msg = (u64::from(sid) << 32) | tx_count;
                    if smp.stage_send(next, msg).is_ok() {
                        tx_count += 1;
                    } else {
                        break;
                    }
                }
                let _ = smp.flush_staged();
                while smp.drain_from(prev, 32, |_| {
                    rx_count += 1;
                }) > 0
                {}

                if rx_count < rx_target {
                    let _ = shard.reactor_mut().tick(true);
                    ticks += 1;
                    if ticks > 100_000 {
                        return Err(OsError::timed_out());
                    }
                }
            }

            let _ = ctx.now();
            if let Some(pool) = shard.io_pool()
                && pool.available() != pool.capacity()
            {
                return Err(OsError::io());
            }

            Ok(rx_count)
        });

        let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
        match res {
            Ok(results) => {
                if results.is_empty() || results.iter().any(|&v| v != 64) {
                    fail(61, b"ShardedRuntime SMP ping-pong count mismatch");
                }
            }
            Err(carbyne_runtime::ShardedError::Reactor {
                err: carbyne_runtime::RuntimeError::UnsupportedKernel,
                ..
            }) if allow_enosys => return,
            Err(_) => fail(62, b"ShardedRuntime SMP ping-pong failed"),
        }
    }

    // 2. 8-shard loopback accept balance (16,000 connections -> 10%..=15% per shard).
    {
        const NUM_SHARDS: usize = 8;
        const TOTAL_CONNS: u64 = 16_000;
        const CLIENT_THREADS: usize = 4;
        const CONNS_PER_CLIENT: u64 = TOTAL_CONNS / (CLIENT_THREADS as u64);

        let mut cfg = ShardedConfig::for_args(
            args,
            8,
            Seed::from_u64(0xACC8_2026),
            TimerPrecision::Precise,
        );
        cfg.shard_arena_bytes = 2 * 1024 * 1024;
        cfg.io_pool = Some(IoPoolConfig::page_4k(16, 4096));
        cfg.reactor.shard.max_inflight_io = 64;
        cfg.reactor.shard.max_tasks = 16;

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok(shared_listener) = SharedTcpListener::bind(bind_addr, 2048) else {
            fail(63, b"SharedTcpListener::bind failed");
        };
        let shared_listener = shared_listener.with_accept_batch(8);
        let bound = shared_listener.local_addr();
        let shared_ref = &shared_listener;

        let Ok(mut maps) = ShardedMaps::new_numa_local(2 * 1024 * 1024, &cfg) else {
            fail(64, b"ShardedMaps::new_numa_local failed");
        };
        let expected_shards = u32::from(maps.num_shards());

        let accepted_total = AtomicU64::new(0);
        let ready_shards = AtomicU32::new(0);
        let per_shard: [AtomicU64; NUM_SHARDS] = [const { AtomicU64::new(0) }; NUM_SHARDS];
        let accepted_ref = &accepted_total;
        let ready_ref = &ready_shards;
        let per_shard_ref = &per_shard;
        let page_size = args.page_size();

        let target_os_addr = match bound {
            SocketAddr::V4(v4) => carbyne_sys::os::net::OsSockAddr::V4 {
                ip: v4.ip().octets(),
                port: v4.port(),
            },
            SocketAddr::V6(_) => fail(65, b"expected IPv4 bound addr"),
        };

        let Ok(mut c_st0) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
            fail(66, b"client stack 0 failed");
        };
        let Ok(mut c_st1) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
            fail(66, b"client stack 1 failed");
        };
        let Ok(mut c_st2) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
            fail(66, b"client stack 2 failed");
        };
        let Ok(mut c_st3) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
            fail(66, b"client stack 3 failed");
        };

        let client_errors = AtomicU64::new(0);
        let client_err_ref = &client_errors;

        let run_res = thread_scope(|sc| {
            let mut cli_handles = [None, None, None, None];
            let stacks = [&mut c_st0, &mut c_st1, &mut c_st2, &mut c_st3];
            for (idx, st) in stacks.into_iter().enumerate() {
                let Ok(h) = sc.spawn(st, ThreadConfig::new(), move || {
                    while ready_ref.load(Ordering::Acquire) < expected_shards {
                        let _ = wait_on_u32(
                            ready_ref,
                            ready_ref.load(Ordering::Relaxed),
                            Some(1_000_000),
                        );
                    }
                    if ready_ref.load(Ordering::Acquire) == u32::MAX {
                        return;
                    }

                    let mut done = 0u64;
                    while done < CONNS_PER_CLIENT {
                        let Ok(fd) = carbyne_sys::os::net::socket(
                            carbyne_sys::os::net::SocketDomain::Ipv4,
                            carbyne_sys::os::net::SocketType::Stream,
                            carbyne_sys::os::net::SocketProtocol::Tcp,
                            carbyne_sys::os::net::SocketFlags::CLOEXEC,
                        ) else {
                            let _ = client_err_ref.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let _ = carbyne_sys::os::net::set_linger(fd, Some(0));

                        #[cfg(target_vendor = "apple")]
                        let conn_res = carbyne_sys::os::darwin::net_connect(fd, target_os_addr);
                        #[cfg(target_os = "linux")]
                        let conn_res = {
                            let mut raw = [0u8; 16];
                            raw[0..2].copy_from_slice(&2u16.to_ne_bytes());
                            raw[2..4].copy_from_slice(&bound.port().to_be_bytes());
                            raw[4..8].copy_from_slice(&[127, 0, 0, 1]);
                            carbyne_sys::os::linux::connect_raw(fd, &raw)
                        };

                        if conn_res.is_ok() {
                            // Wait briefly for server accept+close EOF so server definitely accepted it
                            // before we send RST via SO_LINGER(1, 0).
                            let mut b = [0u8; 1];
                            let _ = carbyne_sys::os::fs::read(fd, &mut b);
                            done += 1;
                        } else {
                            let _ = client_err_ref.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = carbyne_sys::os::fs::close(fd);
                    }
                }) else {
                    fail(67, b"spawn client thread failed");
                };
                cli_handles[idx] = Some(h);
            }

            let srv_res = ShardedRuntime::run_with_maps::<u64, u64, _>(
                &mut maps,
                clock,
                &cfg,
                move |shard| {
                    let sid = shard.shard_id().as_usize();
                    let listener = shard.attach_tcp_listener(shared_ref)?;
                    let ctx = shard.reactor().ctx();

                    let _ = shard.spawn(async move {
                        if ready_ref.fetch_add(1, Ordering::AcqRel) + 1 == expected_shards {
                            let _ = wake_all(ready_ref);
                        }

                        loop {
                            if accepted_ref.load(Ordering::Acquire) >= TOTAL_CONNS {
                                break;
                            }

                            let dl = ctx.deadline_in(Duration::from_millis_saturating(20));
                            match ctx.accept(&listener, Some(dl)).await {
                                Ok(conn) => {
                                    let _ = ctx.close_raw(conn.into_raw(), None).await;
                                    if let Some(slot) = per_shard_ref.get(sid) {
                                        let _ = slot.fetch_add(1, Ordering::Relaxed);
                                    }
                                    let _ = accepted_ref.fetch_add(1, Ordering::AcqRel);
                                }
                                Err(_) => {
                                    if accepted_ref.load(Ordering::Acquire) >= TOTAL_CONNS {
                                        break;
                                    }
                                }
                            }
                        }
                    });

                    let _ = shard.run_until_done()?;
                    if let Some(pool) = shard.io_pool()
                        && pool.available() != pool.capacity()
                    {
                        return Err(OsError::io());
                    }

                    Ok(per_shard_ref
                        .get(sid)
                        .map_or(0, |c| c.load(Ordering::Acquire)))
                },
            );

            if srv_res.is_err() {
                ready_ref.store(u32::MAX, Ordering::Release);
                let _ = wake_all(ready_ref);
            }

            for h in cli_handles.into_iter().flatten() {
                if h.join().is_err() {
                    fail(68, b"client thread join failed");
                }
            }

            srv_res
        });

        let counts = match run_res {
            Ok(c) => c,
            Err(e) => {
                let mut s = carbyne_bytes::InlineStr::<128>::new();
                let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{e}"));
                fail(69, s.as_bytes());
            }
        };

        let actual_shards = counts.len();
        if actual_shards == NUM_SHARDS {
            let sum: u64 = counts.iter().copied().sum();
            if sum != TOTAL_CONNS {
                fail(70, b"8-shard accept-balance total accepted mismatch");
            }
            // Every shard must receive within 10%..=15% (1,600..=2,400) of 16,000 connections.
            let min_allowed = TOTAL_CONNS / 10;
            let max_allowed = (TOTAL_CONNS * 15) / 100;
            for &c in counts.iter() {
                if c < min_allowed || c > max_allowed {
                    fail(71, b"8-shard accept-balance skew outside 10%..=15%");
                }
            }
        }
    }

    // 3. Darwin `Zombie` disk-worker cancellation & multishot recv conservation.
    #[cfg(target_vendor = "apple")]
    {
        let Ok(mut map) = MemoryMap::new(2 * 1024 * 1024, args) else {
            fail(72, b"zombie test map failed");
        };
        let mut arena = map.arena();
        let Ok(pool_val) = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(8, 4096)) else {
            fail(73, b"zombie test IoPool failed");
        };
        let Ok(pool_ref) = arena.alloc_val(pool_val) else {
            fail(74, b"zombie test IoPool alloc failed");
        };
        let pool: &_ = pool_ref;
        let Ok(mut reactor) = OsReactor::new_in(
            &mut arena,
            clock,
            OsReactorConfig::new(
                ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x20B1_E001)),
                TimerPrecision::Precise,
            ),
        ) else {
            fail(75, b"zombie test OsReactor failed");
        };

        let ctx = reactor.ctx();
        let _ = reactor.spawn(async move {
            let Ok((r_fd, w_fd)) = carbyne_sys::os::fs::pipe_nonblock() else {
                return;
            };
            // Drop a pending read future on timeout and verify clean cancellation & buffer return.
            if let Some(buf) = pool.acquire_one() {
                let pipe_cap = carbyne_io::FileCap::new_buffered(RawIoHandle::OsFd(r_fd));
                let dl = ctx.deadline_in(Duration::from_millis_saturating(2));
                let (_res, b) = ctx.read_at(&pipe_cap, u64::MAX, buf, Some(dl)).await;
                drop(b);
            }
            let _ = carbyne_sys::os::fs::close(r_fd);
            let _ = carbyne_sys::os::fs::close(w_fd);
        });

        if reactor.run_until_done().is_err() {
            fail(76, b"zombie/cancel reactor run failed");
        }
        drop(reactor);
        if pool.available() != pool.capacity() {
            fail(77, b"IoPool leaked buffer after cancellation");
        }
    }

    #[cfg(target_os = "macos")]
    if let (Some(before), Ok(after)) = (fds_before, carbyne_sys::os::darwin::open_fd_count())
        && before != after
    {
        fail(78, b"open fd count leaked in smp_suite");
    }
}

fn main(args: ProcessArgs) -> i32 {
    #[cfg(not(miri))]
    verify_formal_dekker_exhaustively();

    verify_portable_topology();
    verify_portable_threads_and_wait();
    verify_portable_smp_mesh_multithread(&args);

    #[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
    verify_sharded_runtime_smp_and_accept_balance(&args);

    let _ = carbyne_sys::write_stdout_all(b"smp_suite ok\n");
    0
}

carbyne_sys::entry!(main);
