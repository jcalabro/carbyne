#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use rcore::ProcessArgs;
use rcore::alloc::{Align, AllocError, MemoryMap};
use rcore::collections::CapError;
use rcore::rand::{ChaCha8Rng, Rng, RngCore, Seed, Zipf, ZipfError, swarm_weights, weighted_index};
use rcore::sys;
use rcore::time::{
    Clock, Deadline, Duration, Instant, ManualClock, OsClock, TimerToken, TimerWheel,
    TimerWheelError, UnixTimestamp,
};

rcore::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn test_time_value_types() -> Result<(), i32> {
    // Duration constants, conversions, overflow, and arithmetic.
    check(Duration::ZERO.is_zero(), 10)?;
    check(Duration::NANOSECOND.as_nanos() == 1, 11)?;
    check(Duration::MICROSECOND.as_nanos() == 1_000, 12)?;
    check(Duration::MILLISECOND.as_nanos() == 1_000_000, 13)?;
    check(Duration::SECOND.as_nanos() == 1_000_000_000, 14)?;
    check(Duration::MINUTE.as_secs() == 60, 15)?;
    check(Duration::HOUR.as_secs() == 3_600, 16)?;
    check(Duration::DAY.as_secs() == 86_400, 17)?;

    check(Duration::from_secs(u64::MAX).is_none(), 18)?;
    check(Duration::from_millis(u64::MAX).is_none(), 19)?;
    check(Duration::from_micros(u64::MAX).is_none(), 20)?;
    check(
        Duration::from_secs_saturating(u64::MAX) == Duration::MAX,
        21,
    )?;
    check(
        Duration::from_millis_saturating(u64::MAX) == Duration::MAX,
        22,
    )?;
    check(
        Duration::from_micros_saturating(u64::MAX) == Duration::MAX,
        23,
    )?;

    let d = Duration::from_secs_nanos(12, 345_678_901).ok_or(24)?;
    check(d.as_secs() == 12, 25)?;
    check(d.subsec_nanos() == 345_678_901, 26)?;
    check(d.subsec_micros() == 345_678, 27)?;
    check(d.subsec_millis() == 345, 28)?;
    check(d.as_millis() == 12_345, 29)?;
    check(d.as_micros() == 12_345_678, 30)?;

    check(
        Duration::MAX.checked_add(Duration::NANOSECOND).is_none(),
        31,
    )?;
    check(
        Duration::MAX.saturating_add(Duration::SECOND) == Duration::MAX,
        32,
    )?;
    check(
        Duration::ZERO.checked_sub(Duration::NANOSECOND).is_none(),
        33,
    )?;
    check(
        Duration::ZERO.saturating_sub(Duration::SECOND) == Duration::ZERO,
        34,
    )?;
    check(Duration::SECOND.checked_div(0).is_none(), 35)?;
    check(
        Duration::SECOND.checked_div(4) == Duration::from_millis(250),
        36,
    )?;
    check(Duration::MAX.checked_mul(2).is_none(), 37)?;
    check(Duration::MAX.saturating_mul(2) == Duration::MAX, 38)?;
    check(
        Duration::SECOND.abs_diff(Duration::from_millis(250).ok_or(39)?)
            == Duration::from_millis(750).ok_or(40)?,
        41,
    )?;

    // Instant arithmetic and boundary wraparound checks.
    check(Instant::MAX.checked_add(Duration::NANOSECOND).is_none(), 42)?;
    check(
        Instant::MAX.saturating_add(Duration::SECOND) == Instant::MAX,
        43,
    )?;
    check(
        Instant::EPOCH.checked_sub(Duration::NANOSECOND).is_none(),
        44,
    )?;
    check(
        Instant::EPOCH.saturating_sub(Duration::SECOND) == Instant::EPOCH,
        45,
    )?;

    let t1 = Instant::from_nanos(10_000);
    let t2 = Instant::from_nanos(15_500);
    check(
        t2.checked_duration_since(t1) == Some(Duration::from_nanos(5_500)),
        46,
    )?;
    check(t1.checked_duration_since(t2).is_none(), 47)?;
    check(t1.saturating_duration_since(t2) == Duration::ZERO, 48)?;
    check(t1.abs_diff(t2) == Duration::from_nanos(5_500), 49)?;

    // Deadline checks.
    let dl = t1.deadline_after(Duration::from_nanos(500)).ok_or(50)?;
    check(!dl.is_expired(Instant::from_nanos(10_499)), 51)?;
    check(dl.is_expired(Instant::from_nanos(10_500)), 52)?;
    check(dl.is_expired(Instant::from_nanos(10_501)), 53)?;
    check(
        dl.remaining(Instant::from_nanos(10_200)) == Duration::from_nanos(300),
        54,
    )?;
    check(
        dl.checked_remaining(Instant::from_nanos(10_501)).is_none(),
        55,
    )?;
    check(
        dl.overdue(Instant::from_nanos(10_600)) == Duration::from_nanos(100),
        56,
    )?;
    check(
        Instant::MAX.deadline_after(Duration::NANOSECOND).is_none(),
        57,
    )?;
    check(
        Deadline::after_saturating(Instant::MAX, Duration::SECOND) == Deadline::NEVER,
        58,
    )?;
    check(Deadline::IMMEDIATE.is_expired(Instant::EPOCH), 59)?;

    // UnixTimestamp negative timestamps, normalization, Ord, carry/borrow.
    check(
        UnixTimestamp::from_secs_nanos(0, 1_000_000_000).is_none(),
        60,
    )?;
    let neg_1ms = UnixTimestamp::from_millis(-1);
    check(
        neg_1ms.secs() == -1 && neg_1ms.subsec_nanos() == 999_000_000,
        61,
    )?;
    let neg_1000ms = UnixTimestamp::from_millis(-1_000);
    check(
        neg_1000ms.secs() == -1 && neg_1000ms.subsec_nanos() == 0,
        62,
    )?;
    let pos_1ms = UnixTimestamp::from_millis(1);
    check(neg_1000ms < neg_1ms, 63)?;
    check(neg_1ms < UnixTimestamp::UNIX_EPOCH, 64)?;
    check(UnixTimestamp::UNIX_EPOCH < pos_1ms, 65)?;

    let bridged = neg_1ms
        .checked_add(Duration::from_millis(2).ok_or(66)?)
        .ok_or(67)?;
    check(bridged == pos_1ms, 68)?;
    let back = pos_1ms
        .checked_sub(Duration::from_millis(2).ok_or(69)?)
        .ok_or(70)?;
    check(back == neg_1ms, 71)?;
    check(
        pos_1ms.checked_duration_since(neg_1ms) == Duration::from_millis(2),
        72,
    )?;
    check(neg_1ms.checked_duration_since(pos_1ms).is_none(), 73)?;

    let max_ts = UnixTimestamp::from_secs_nanos(i64::MAX, 999_999_999).ok_or(74)?;
    check(max_ts.checked_add(Duration::NANOSECOND).is_none(), 75)?;
    let min_ts = UnixTimestamp::from_secs_nanos(i64::MIN, 0).ok_or(76)?;
    check(min_ts.checked_sub(Duration::NANOSECOND).is_none(), 77)?;

    Ok(())
}

fn read_via_capability(clock: &impl Clock) -> (Instant, UnixTimestamp) {
    (clock.now(), clock.unix_now())
}

fn test_clocks(args: ProcessArgs) -> Result<(), i32> {
    // 1. ManualClock deterministic behavior & NTP jumps.
    let manual = ManualClock::new(
        Instant::from_nanos(1_000),
        UnixTimestamp::from_secs(1_700_000_000),
    );
    let (m0, u0) = read_via_capability(&manual);
    check(m0 == Instant::from_nanos(1_000), 100)?;
    check(u0 == UnixTimestamp::from_secs(1_700_000_000), 101)?;

    let m1 = manual.advance(Duration::SECOND).ok_or(102)?;
    check(m1 == Instant::from_nanos(1_000_001_000), 103)?;
    check(
        manual.unix_now() == UnixTimestamp::from_secs(1_700_000_001),
        104,
    )?;

    // Reject backward advance_to without mutating state.
    check(manual.advance_to(Instant::from_nanos(500)).is_none(), 105)?;
    check(manual.now() == m1, 106)?;

    // Reject overflow advance without mutating state.
    check(manual.advance(Duration::MAX).is_none(), 107)?;
    check(manual.now() == m1, 108)?;

    // Simulate backward NTP wall-clock jump while monotonic clock keeps moving forward.
    manual.set_unix_now(UnixTimestamp::from_secs(1_600_000_000));
    let delta = manual
        .advance_to(Instant::from_nanos(2_000_001_000))
        .ok_or(109)?;
    check(delta == Duration::SECOND, 110)?;
    check(
        manual.unix_now() == UnixTimestamp::from_secs(1_600_000_001),
        111,
    )?;

    // 2. OsClock (vDSO fast path when available) vs syscall-only OsClock.
    let os_vdso = OsClock::from_args(args);
    let os_sys = OsClock::syscall_only();
    check(!os_sys.uses_vdso(), 112)?;

    let mut prev_vdso = os_vdso.try_now().map_err(|_| 113)?;
    let mut prev_sys = os_sys.try_now().map_err(|_| 114)?;

    let iters = if cfg!(miri) { 16 } else { 512 };
    for _ in 0..iters {
        let cur_vdso = os_vdso.try_now().map_err(|_| 115)?;
        let cur_sys = os_sys.try_now().map_err(|_| 116)?;
        check(cur_vdso >= prev_vdso, 117)?;
        check(cur_sys >= prev_sys, 118)?;
        prev_vdso = cur_vdso;
        prev_sys = cur_sys;
    }

    // Both clock paths must agree on the same CLOCK_MONOTONIC & CLOCK_REALTIME domains.
    let (c_mono, c_unix) = read_via_capability(&os_vdso);
    let s_mono = os_sys.now();
    let s_unix = os_sys.unix_now();
    check(c_mono.abs_diff(s_mono) < Duration::SECOND, 119)?;
    let unix_diff = if c_unix >= s_unix {
        c_unix.checked_duration_since(s_unix)
    } else {
        s_unix.checked_duration_since(c_unix)
    };
    check(
        unix_diff.is_some_and(|d| d < Duration::from_secs(5).unwrap_or(Duration::MAX)),
        120,
    )?;

    Ok(())
}

fn test_timer_wheel_core(args: ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(256 * 1024, &args).map_err(|_| 200)?;
    let mut arena = map.arena();

    // Zero tick must fail without consuming arena bytes.
    let rem_before = arena.remaining();
    check(
        TimerWheel::new_in(&mut arena, 64, Duration::ZERO, Instant::EPOCH).err()
            == Some(TimerWheelError::ZeroTick),
        201,
    )?;
    check(arena.remaining() == rem_before, 202)?;

    // Undersized arena must fail atomically without mutating arena cursor.
    let mut tiny_arena = arena.split(64, Align::of::<u64>()).map_err(|_| 203)?;
    let tiny_rem = tiny_arena.remaining();
    check(
        TimerWheel::new_in(&mut tiny_arena, 64, Duration::MILLISECOND, Instant::EPOCH).err()
            == Some(TimerWheelError::Alloc(AllocError::OutOfMemory)),
        203,
    )?;
    check(tiny_arena.remaining() == tiny_rem, 204)?;

    // Sub-tick exact nanosecond precision: never fire early, never fire late.
    let mut wheel = arena
        .carve_timer_wheel(64, Duration::MILLISECOND, Instant::EPOCH)
        .map_err(|_| 205)?;
    let mut out = [TimerToken::from_u64(1u64 << 32).ok_or(206)?; 64];

    let t_exact = wheel
        .schedule(Instant::from_nanos(1_000_000))
        .map_err(|_| 207)?;
    let t_plus1 = wheel
        .schedule(Instant::from_nanos(1_000_001))
        .map_err(|_| 208)?;
    let t_mid = wheel
        .schedule(Instant::from_nanos(1_500_000))
        .map_err(|_| 209)?;
    let t_end = wheel
        .schedule(Instant::from_nanos(1_999_999))
        .map_err(|_| 210)?;
    let t_next = wheel
        .schedule(Instant::from_nanos(2_000_000))
        .map_err(|_| 211)?;

    check(
        wheel.next_expiry() == Some(Instant::from_nanos(1_000_000)),
        212,
    )?;
    check(
        wheel.advance_to(Instant::from_nanos(999_999), &mut out) == 0,
        213,
    )?;

    check(
        wheel.advance_to(Instant::from_nanos(1_000_000), &mut out) == 1,
        214,
    )?;
    check(out[0] == t_exact, 215)?;
    check(
        wheel.next_expiry() == Some(Instant::from_nanos(1_000_001)),
        216,
    )?;

    check(
        wheel.advance_to(Instant::from_nanos(1_000_001), &mut out) == 1,
        217,
    )?;
    check(out[0] == t_plus1, 218)?;

    check(
        wheel.advance_to(Instant::from_nanos(1_499_999), &mut out) == 0,
        219,
    )?;
    check(
        wheel.advance_to(Instant::from_nanos(1_500_000), &mut out) == 1,
        220,
    )?;
    check(out[0] == t_mid, 221)?;

    check(
        wheel.advance_to(Instant::from_nanos(1_999_999), &mut out) == 1,
        222,
    )?;
    check(out[0] == t_end, 223)?;

    check(
        wheel.advance_to(Instant::from_nanos(2_000_000), &mut out) == 1,
        224,
    )?;
    check(out[0] == t_next, 225)?;
    check(wheel.is_empty() && wheel.next_expiry().is_none(), 226)?;

    // Backpressure-safe partial batch draining.
    let mut scheduled = [t_exact; 25];
    for (i, slot) in scheduled.iter_mut().enumerate() {
        let dl = Instant::from_nanos(3_000_000 + (i as u64) * 500_000);
        *slot = wheel.schedule(dl).map_err(|_| 227)?;
    }

    let mut small = [t_exact; 3];
    let mut seen = [false; 25];
    let mut total_expired = 0usize;
    loop {
        let n = wheel.advance_to(Instant::from_nanos(100_000_000), &mut small);
        if n == 0 {
            break;
        }
        for tok in small.iter().take(n) {
            let mut found = false;
            for (idx, &orig) in scheduled.iter().enumerate() {
                if orig == *tok {
                    check(!seen[idx], 228)?;
                    seen[idx] = true;
                    found = true;
                    break;
                }
            }
            check(found, 229)?;
            total_expired += 1;
        }
    }
    check(total_expired == 25 && wheel.is_empty(), 230)?;

    // ABA safety and TimerToken raw u64 round-trip.
    let mut aba_wheel = arena
        .carve_timer_wheel(1, Duration::NANOSECOND, Instant::EPOCH)
        .map_err(|_| 231)?;
    let first = aba_wheel
        .schedule(Instant::from_nanos(10))
        .map_err(|_| 232)?;
    check(TimerToken::from_u64(first.to_u64()) == Some(first), 233)?;
    check(
        aba_wheel.schedule(Instant::from_nanos(20)) == Err(CapError),
        234,
    )?;
    check(aba_wheel.cancel(first), 235)?;
    check(!aba_wheel.cancel(first), 236)?;

    for iter in 0..32u64 {
        let cur = aba_wheel
            .schedule(Instant::from_nanos(100 + iter))
            .map_err(|_| 237)?;
        check(cur != first, 238)?;
        check(!aba_wheel.contains(first), 239)?;
        check(aba_wheel.deadline_of(first).is_none(), 240)?;
        check(!aba_wheel.cancel(first), 241)?;
        check(aba_wheel.cancel(cur), 242)?;
    }

    Ok(())
}

fn test_timer_wheel_all_levels_and_overflow(args: ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(256 * 1024, &args).map_err(|_| 250)?;
    let mut arena = map.arena();

    // Use 1 ns tick so all 6 levels (0..36 bits) + overflow (> 36 bits) + Instant::MAX are hit.
    let mut wheel = arena
        .carve_timer_wheel(32, Duration::NANOSECOND, Instant::EPOCH)
        .map_err(|_| 251)?;

    let deadlines: [u64; 10] = [
        0,                // immediate / overdue
        17,               // level 0
        128 + 5,          // level 1
        (1 << 12) + 99,   // level 2
        (1 << 18) + 777,  // level 3
        (1 << 24) + 1234, // level 4
        (1 << 30) + 5678, // level 5
        (1 << 36) + 42,   // overflow epoch 1
        (3 << 36) + 999,  // overflow epoch 3 (multi-epoch jump!)
        u64::MAX,         // Instant::MAX ceiling
    ];

    let mut tokens = [TimerToken::from_u64(1u64 << 32).ok_or(252)?; 10];
    for (i, &ns) in deadlines.iter().enumerate() {
        tokens[i] = wheel.schedule(Instant::from_nanos(ns)).map_err(|_| 253)?;
    }

    let mut out = [tokens[0]; 16];
    for (i, &ns) in deadlines.iter().enumerate() {
        check(wheel.next_expiry() == Some(Instant::from_nanos(ns)), 254)?;
        if ns > 0 {
            check(
                wheel.advance_to(Instant::from_nanos(ns - 1), &mut out) == 0,
                255,
            )?;
        }
        let n = wheel.advance_to(Instant::from_nanos(ns), &mut out);
        check(n == 1 && out[0] == tokens[i], 256)?;
    }

    check(wheel.is_empty() && wheel.next_expiry().is_none(), 257)?;
    Ok(())
}

fn test_timer_wheel_differential_swarm(args: ProcessArgs) -> Result<(), i32> {
    const CAP: usize = 64;

    let mut map = MemoryMap::new(256 * 1024, &args).map_err(|_| 260)?;
    let mut arena = map.arena();

    let seeds = if cfg!(miri) { 4u64 } else { 24u64 };
    let ops_per_seed = if cfg!(miri) { 250usize } else { 4_000usize };

    let dummy = TimerToken::from_u64(1u64 << 32).ok_or(261)?;

    for seed_idx in 0..seeds {
        let mut rng = Rng::from_seed(Seed::from_u64(0x7100_0000 + seed_idx));
        let tick_choices = [1u64, 7, 64, 1_000, 1_000_000];
        let tick_ns = *rng.choose(&tick_choices).ok_or(262)?;

        let mut scope = arena.checkpoint();
        let mut wheel = scope
            .carve_timer_wheel(
                u32::try_from(CAP).unwrap_or(64),
                Duration::from_nanos(tick_ns),
                Instant::EPOCH,
            )
            .map_err(|_| 263)?;

        // Simple reference model: parallel arrays of live `(token, deadline)`.
        let mut model: [Option<(TimerToken, Instant)>; CAP] = [None; CAP];
        let mut model_len = 0usize;
        let mut cur_now = Instant::EPOCH;

        // Swarm weights: each seed emphasizes a different mix of operations.
        let weights = swarm_weights::<7>(&mut rng, 4, 20);
        let mut out = [dummy; 16];

        for _ in 0..ops_per_seed {
            let op = weighted_index(&mut rng, &weights).unwrap_or(0);
            match op {
                0 | 1 => {
                    // Schedule near or far deadline (including overdue and extreme leaps).
                    let dl = if op == 0 {
                        let offset = rng
                            .range_u64(tick_ns.saturating_mul(256).max(16))
                            .unwrap_or(0);
                        if rng.chance(1, 10) {
                            cur_now.saturating_sub(Duration::from_nanos(offset))
                        } else {
                            cur_now.saturating_add(Duration::from_nanos(offset))
                        }
                    } else {
                        let shift = rng.range_u32(42).unwrap_or(0);
                        let delta =
                            (1u64 << shift).saturating_add(rng.range_u64(1024).unwrap_or(0));
                        cur_now.saturating_add(Duration::from_nanos(delta))
                    };

                    let res = wheel.schedule(dl);
                    if model_len == CAP {
                        check(res == Err(CapError), 264)?;
                    } else {
                        let tok = res.map_err(|_| 265)?;
                        check(wheel.contains(tok), 266)?;
                        check(wheel.deadline_of(tok) == Some(dl), 267)?;
                        let mut inserted = false;
                        for entry in &mut model {
                            if entry.is_none() {
                                *entry = Some((tok, dl));
                                model_len += 1;
                                inserted = true;
                                break;
                            }
                        }
                        check(inserted, 268)?;
                    }
                }
                2 => {
                    // Cancel a live timer.
                    if model_len > 0 {
                        let pick = rng.range_usize(CAP).unwrap_or(0);
                        for off in 0..CAP {
                            let idx = (pick + off) % CAP;
                            if let Some((tok, _)) = model[idx] {
                                check(wheel.cancel(tok), 269)?;
                                check(!wheel.cancel(tok), 270)?;
                                model[idx] = None;
                                model_len -= 1;
                                break;
                            }
                        }
                    }
                }
                3..=5 => {
                    // Advance time: small step, jump to next_expiry, or large jump.
                    let target = match op {
                        3 => {
                            let step = rng.range_u64(tick_ns.saturating_mul(8).max(4)).unwrap_or(0);
                            cur_now.saturating_add(Duration::from_nanos(step))
                        }
                        4 => wheel.next_expiry().map_or_else(
                            || cur_now.saturating_add(Duration::from_nanos(tick_ns)),
                            |next| next.max(cur_now),
                        ),
                        _ => {
                            let shift = rng.range_u32(38).unwrap_or(0);
                            cur_now.saturating_add(Duration::from_nanos(1u64 << shift))
                        }
                    };

                    // Drain in random small batch sizes to stress partial-drain backpressure!
                    let batch_cap = rng.range_usize(out.len()).unwrap_or(0) + 1;
                    let mut drained_total = 0usize;
                    loop {
                        let n = wheel.advance_to(target, &mut out[..batch_cap]);
                        for &tok in out.iter().take(n) {
                            let mut matched = false;
                            for entry in &mut model {
                                if let Some((mtok, mdl)) = *entry
                                    && mtok == tok
                                {
                                    check(mdl <= target, 271)?;
                                    *entry = None;
                                    model_len -= 1;
                                    matched = true;
                                    break;
                                }
                            }
                            check(matched, 272)?;
                            drained_total += 1;
                        }
                        if n < batch_cap {
                            break;
                        }
                    }
                    let _ = drained_total;
                    cur_now = target;

                    // No remaining live timer may have `deadline <= cur_now`.
                    for entry in &model {
                        if let Some((_, mdl)) = *entry {
                            check(mdl > cur_now, 273)?;
                        }
                    }
                }
                _ => {
                    // Occasional clear.
                    if rng.chance(1, 32) {
                        wheel.clear();
                        model = [None; CAP];
                        model_len = 0;
                    }
                }
            }

            // Step-by-step invariant verification: `len()` and `next_expiry()` must match exact model!
            check(wheel.len() as usize == model_len, 274)?;
            let mut expected_min: Option<Instant> = None;
            for entry in &model {
                if let Some((_, dl)) = *entry {
                    expected_min = Some(match expected_min {
                        Some(cur) if cur <= dl => cur,
                        _ => dl,
                    });
                }
            }
            check(wheel.next_expiry() == expected_min, 275)?;
        }
    }

    Ok(())
}

fn test_rand_determinism_and_os_entropy(args: ProcessArgs) -> Result<(), i32> {
    // 1. Raw getrandom + Seed::from_os + Seed::from_aux_random.
    let mut empty = [];
    check(sys::getrandom(&mut empty) == Ok(0), 300)?;

    let s1 = Seed::from_os().map_err(|_| 301)?;
    let s2 = Seed::from_os().map_err(|_| 302)?;
    check(s1 != s2, 303)?;
    check(s1.as_bytes() != &[0u8; 32], 304)?;

    if args.random_bytes().is_some() {
        let aux1 = Seed::from_aux_random(args).ok_or(305)?;
        let aux2 = Seed::from_aux_random(args).ok_or(306)?;
        check(aux1 == aux2, 307)?;
    }

    // 2. Zero seed must never degenerate to an all-zero stream.
    let mut zero_rng = Rng::from_seed(Seed::from_bytes([0u8; 32]));
    let z0 = zero_rng.next_u64();
    let z1 = zero_rng.next_u64();
    check(z0 != 0 && z1 != 0 && z0 != z1, 308)?;

    // 3. Seed::derive domain & index separation + reproducibility.
    let root = Seed::from_u64(0xdead_beef_cafe_babe);
    let d_net_0 = root.derive(b"net", 0);
    let d_net_1 = root.derive(b"net", 1);
    let d_disk_0 = root.derive(b"disk", 0);
    check(d_net_0 == root.derive(b"net", 0), 309)?;
    check(d_net_0 != d_net_1, 310)?;
    check(d_net_0 != d_disk_0, 311)?;
    check(d_net_0 != root, 312)?;

    // 4. Rng::fork non-overlapping streams.
    let mut parent = Rng::from_seed(root);
    let mut child = parent.fork();
    let mut same_count = 0usize;
    for _ in 0..32 {
        if parent.next_u64() == child.next_u64() {
            same_count += 1;
        }
    }
    check(same_count == 0, 313)?;

    // 5. ChaCha8Rng chunk-invariance, seekability, and stream separation.
    let mut c_one_shot = ChaCha8Rng::from_seed(root);
    let mut full = [0u8; 256];
    c_one_shot.fill_bytes(&mut full);

    let mut c_chunked = ChaCha8Rng::from_seed(root);
    let mut chunked = [0u8; 256];
    let sizes = [1usize, 3, 7, 15, 38, 64, 65, 63];
    let mut off = 0usize;
    for sz in sizes {
        c_chunked.fill_bytes(&mut chunked[off..off + sz]);
        off += sz;
    }
    check(off == 256 && full == chunked, 314)?;

    // Seek directly to block 2 (byte offset 128) and verify exact match.
    let mut c_seek = ChaCha8Rng::from_seed(root);
    c_seek.set_block_counter(2);
    let mut tail = [0u8; 64];
    c_seek.fill_bytes(&mut tail);
    check(tail == full[128..192], 315)?;

    // Different stream IDs produce different keystreams.
    let mut c_s1 = ChaCha8Rng::with_stream(root, 1);
    let mut other = [0u8; 64];
    c_s1.fill_bytes(&mut other);
    check(other != full[..64], 316)?;

    // RngCore trait dispatch.
    let r_trait: &mut dyn RngCore = &mut parent;
    let v = r_trait.next_u64();
    let mut b = [0u8; 16];
    r_trait.fill_bytes(&mut b);
    check(v != 0 || b != [0u8; 16], 317)?;

    Ok(())
}

fn test_rand_statistics_and_distributions() -> Result<(), i32> {
    let mut rng = Rng::from_u64(0x1234_5678_9abc_def0);
    let mut cc = ChaCha8Rng::from_u64(0x1234_5678_9abc_def0);

    // 1. Bit-balance across all 64 bit positions for both Rng and ChaCha8Rng.
    let bit_samples = if cfg!(miri) { 2_000usize } else { 40_000usize };
    let mut rng_bits = [0usize; 64];
    let mut cc_bits = [0usize; 64];
    for _ in 0..bit_samples {
        let a = rng.next_u64();
        let b = cc.next_u64();
        for bit in 0..64 {
            rng_bits[bit] += usize::from((a >> bit) & 1 != 0);
            cc_bits[bit] += usize::from((b >> bit) & 1 != 0);
        }
    }
    let lo = (bit_samples * 45) / 100;
    let hi = (bit_samples * 55) / 100;
    for bit in 0..64 {
        check(rng_bits[bit] >= lo && rng_bits[bit] <= hi, 330)?;
        check(cc_bits[bit] >= lo && cc_bits[bit] <= hi, 331)?;
    }

    // 2. Unbiased Lemire range edge cases & uniformity on non-power-of-2 bound (13).
    check(rng.range_u64(0).is_none(), 332)?;
    check(rng.range_u64(1) == Some(0), 333)?;
    check(rng.range_u32(0).is_none(), 334)?;
    check(rng.range_u32(1) == Some(0), 335)?;
    check(rng.range_inclusive_u64(10, 9).is_none(), 336)?;
    check(rng.range_inclusive_u64(7, 7) == Some(7), 337)?;
    let _ = rng.range_inclusive_u64(0, u64::MAX).ok_or(338)?;

    let range_n = if cfg!(miri) { 2_600usize } else { 65_000usize };
    let mut buckets = [0usize; 13];
    for _ in 0..range_n {
        let v = rng.range_u64(13).ok_or(339)?;
        check(v < 13, 340)?;
        buckets[usize::try_from(v).unwrap_or(0)] += 1;
    }
    let exp = range_n / 13;
    let tol = exp / 5 + 20;
    for &c in &buckets {
        check(c + tol >= exp && c <= exp + tol, 341)?;
    }

    // 3. Fisher-Yates shuffle uniformity across all 4! = 24 permutations.
    let shuf_n = if cfg!(miri) { 2_400usize } else { 24_000usize };
    let mut perm_counts = [0usize; 24];
    for _ in 0..shuf_n {
        let mut arr = [0u8, 1, 2, 3];
        rng.shuffle(&mut arr);
        let code = perm4_index(arr).ok_or(342)?;
        perm_counts[code] += 1;
    }
    let exp_p = shuf_n / 24;
    let tol_p = exp_p / 3 + 20;
    for &c in &perm_counts {
        check(c + tol_p >= exp_p && c <= exp_p + tol_p, 343)?;
    }

    // 4. chance() boundary and probability check.
    check(!rng.chance(0, 100), 344)?;
    check(!rng.chance(1, 0), 345)?;
    check(rng.chance(100, 100), 346)?;
    check(rng.chance(200, 100), 347)?;
    let chance_n = if cfg!(miri) { 1_000usize } else { 20_000usize };
    let mut hits = 0usize;
    for _ in 0..chance_n {
        if rng.chance(1, 4) {
            hits += 1;
        }
    }
    check(
        hits >= (chance_n * 20) / 100 && hits <= (chance_n * 30) / 100,
        348,
    )?;

    // 5. Zipf validation, harmonic (s = 1.0), heavy (s = 1.5), uniform (s = 0.0), huge N.
    check(
        Zipf::new(0, 1.0).err() == Some(ZipfError::ZeroPopulation),
        350,
    )?;
    check(
        Zipf::new(10, -0.5).err() == Some(ZipfError::InvalidSkew),
        351,
    )?;
    check(
        Zipf::new(10, f64::NAN).err() == Some(ZipfError::InvalidSkew),
        352,
    )?;
    check(
        Zipf::new(10, f64::INFINITY).err() == Some(ZipfError::InvalidSkew),
        353,
    )?;

    let z_one = Zipf::new(1, 1.0).map_err(|_| 354)?;
    for _ in 0..16 {
        check(z_one.sample(&mut rng) == 0, 355)?;
    }

    // Harmonic Zipf (s = 1.0, n = 8): verify P(0) ≈ 2 * P(1) ≈ 3 * P(2) and monotone decay.
    let z_harm = Zipf::new(8, 1.0).map_err(|_| 356)?;
    let zipf_n = if cfg!(miri) { 3_000usize } else { 60_000usize };
    let mut zcounts = [0usize; 8];
    for _ in 0..zipf_n {
        let k = z_harm.sample(&mut rng);
        check(k < 8, 357)?;
        zcounts[usize::try_from(k).unwrap_or(0)] += 1;
    }
    // H_8 = 1 + 1/2 + ... + 1/8 = 2.717857...; P(0) = 1 / H_8 ≈ 0.3679, P(1) ≈ 0.1840.
    let c0 = zcounts[0];
    let c1 = zcounts[1];
    let c2 = zcounts[2];
    check(c0 > c1 && c1 > c2 && c2 > zcounts[7], 358)?;
    check(c0 >= (zipf_n * 32) / 100 && c0 <= (zipf_n * 42) / 100, 359)?;
    check(c1 >= (zipf_n * 14) / 100 && c1 <= (zipf_n * 23) / 100, 360)?;

    // Skew > 1.0 (s = 1.5, n = 8): even steeper concentration at rank 0.
    let z_steep = Zipf::new(8, 1.5).map_err(|_| 361)?;
    let mut steep_0 = 0usize;
    for _ in 0..zipf_n {
        let k = z_steep.sample(&mut rng);
        check(k < 8, 362)?;
        if k == 0 {
            steep_0 += 1;
        }
    }
    check(steep_0 > c0, 363)?;

    // Huge population N = 1_000_000_000 works in O(1) space.
    let z_huge = Zipf::new(1_000_000_000, 1.1).map_err(|_| 364)?;
    for _ in 0..64 {
        check(z_huge.sample(&mut rng) < 1_000_000_000, 365)?;
    }

    // 6. weighted_index & swarm_weights.
    check(weighted_index(&mut rng, &[]).is_none(), 366)?;
    check(weighted_index(&mut rng, &[0, 0, 0]).is_none(), 367)?;
    check(weighted_index(&mut rng, &[u64::MAX, 1]).is_none(), 368)?;

    let w_n = if cfg!(miri) { 1_000usize } else { 10_000usize };
    let mut w_hits = [0usize; 3];
    for _ in 0..w_n {
        let idx = weighted_index(&mut rng, &[1, 3, 6]).ok_or(369)?;
        w_hits[idx] += 1;
    }
    check(w_hits[2] > w_hits[1] && w_hits[1] > w_hits[0], 370)?;

    for _ in 0..32 {
        let sw = swarm_weights::<6>(&mut rng, 3, 10);
        let active = sw.iter().filter(|&&w| w > 0).count();
        check(active >= 3, 371)?;
        check(sw.iter().all(|&w| w <= 10), 372)?;
    }

    Ok(())
}

fn perm4_index(p: [u8; 4]) -> Option<usize> {
    let mut used = [false; 4];
    let mut rank = 0usize;
    let fact = [6usize, 2, 1, 1];
    for (pos, &val) in p.iter().enumerate() {
        let v = usize::from(val);
        if v >= 4 || used[v] {
            return None;
        }
        let mut smaller_unused = 0usize;
        for &u in used.iter().take(v) {
            if !u {
                smaller_unused += 1;
            }
        }
        rank += smaller_unused * fact[pos];
        used[v] = true;
    }
    Some(rank)
}

fn main(args: ProcessArgs) -> i32 {
    if let Err(code) = test_time_value_types()
        .and_then(|()| test_clocks(args))
        .and_then(|()| test_timer_wheel_core(args))
        .and_then(|()| test_timer_wheel_all_levels_and_overflow(args))
        .and_then(|()| test_timer_wheel_differential_swarm(args))
        .and_then(|()| test_rand_determinism_and_os_entropy(args))
        .and_then(|()| test_rand_statistics_and_distributions())
    {
        return code;
    }

    if rcore::write_stdout_all(b"determinism_suite ok\n").is_err() {
        return 1;
    }

    0
}
