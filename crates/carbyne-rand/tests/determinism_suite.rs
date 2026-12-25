#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::num::NonZeroU64;

use carbyne_alloc::{Align, AllocError, Lease, MemoryMap};
use carbyne_collections::CapError;
use carbyne_rand::{
    ChaCha8Rng, Rng, RngCore, SecureRng, Seed, Zipf, ZipfError, swarm_weights, weighted_index,
};
use carbyne_sys::os;
use carbyne_sys::{PageFaults, ProcessArgs};
use carbyne_time::{
    ArenaTimeExt, Clock, Deadline, Duration, Instant, ManualClock, OsClock, TimerToken, TimerWheel,
    TimerWheelError, UnixTimestamp,
};

carbyne_sys::entry!(main);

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
    check(!wheel.contains(TimerToken::DANGLING), 206)?;
    let mut out = [TimerToken::DANGLING; 64];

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

    let mut tokens = [TimerToken::DANGLING; 10];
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

    let mut map = MemoryMap::new(16 * 1024, &args).map_err(|_| 260)?;
    let mut arena = map.arena();

    let (seeds, ops_per_seed): (u64, usize) = if cfg!(miri) {
        (2, 48)
    } else if cfg!(debug_assertions) {
        (12, 800)
    } else {
        (24, 2_500)
    };

    for seed_idx in 0..seeds {
        let mut rng = Rng::from_seed(Seed::from_u64(0x7100_0000 + seed_idx));
        let tick_choices = [1u64, 3, 7, 64, 1_000, 1_000_000];
        let tick_ns = *rng.choose(&tick_choices).ok_or(262)?;

        let mut scope = arena.checkpoint();
        let mut wheel = scope
            .carve_timer_wheel(
                u32::try_from(CAP).unwrap_or(64),
                Duration::from_nanos(tick_ns),
                Instant::EPOCH,
            )
            .map_err(|_| 263)?;

        // Simple reference model: parallel arrays of live `(token, deadline, was_overdue)`.
        let mut model: [Option<(TimerToken, Instant, bool)>; CAP] = [None; CAP];
        let mut model_len = 0usize;
        let mut cur_now = Instant::EPOCH;

        // Swarm weights: each seed emphasizes a different mix of operations.
        let weights = swarm_weights::<7>(&mut rng, 4, 20);
        let mut out = [TimerToken::DANGLING; 16];

        for _ in 0..ops_per_seed {
            let op = weighted_index(&mut rng, &weights).unwrap_or(0);
            match op {
                0 | 1 => {
                    // Schedule near or far deadline (including overdue, multi-epoch, and Instant::MAX).
                    let dl = if op == 0 {
                        let offset = rng
                            .range_u64(tick_ns.saturating_mul(256).max(16))
                            .unwrap_or(0);
                        if rng.chance(1, 10) {
                            cur_now.saturating_sub(Duration::from_nanos(offset))
                        } else {
                            cur_now.saturating_add(Duration::from_nanos(offset))
                        }
                    } else if rng.chance(1, 32) {
                        Instant::MAX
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
                        let was_overdue = dl < wheel.now();
                        let mut inserted = false;

                        for entry in &mut model {
                            if entry.is_none() {
                                *entry = Some((tok, dl, was_overdue));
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
                            if let Some((tok, _, _)) = model[idx] {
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
                    // Advance time: small step, jump to next_expiry, or large multi-epoch jump.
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
                            let shift = rng.range_u32(39).unwrap_or(0);
                            cur_now.saturating_add(Duration::from_nanos(1u64 << shift))
                        }
                    };

                    // Occasionally probe with an empty slice first (`&mut []`).
                    if rng.chance(1, 8) {
                        let n0 = wheel.advance_to(target, &mut []);
                        check(n0 == 0, 276)?;
                        for entry in &model {
                            if let Some((_, mdl, overdue)) = *entry
                                && !overdue
                            {
                                check(wheel.now() <= mdl, 277)?;
                            }
                        }
                    }

                    // Drain in random small batch sizes (including 1!) to stress partial backpressure.
                    let batch_cap = rng.range_usize(out.len()).unwrap_or(0) + 1;
                    loop {
                        let n = wheel.advance_to(target, &mut out[..batch_cap]);
                        for &tok in out.iter().take(n) {
                            let mut matched = false;
                            for entry in &mut model {
                                if let Some((mtok, mdl, _)) = *entry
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
                        }

                        // Even mid-drain, `wheel.now()` must never overshoot any non-overdue live timer!
                        for entry in &model {
                            if let Some((_, mdl, overdue)) = *entry
                                && !overdue
                            {
                                check(wheel.now() <= mdl, 278)?;
                            }
                        }

                        if n < batch_cap {
                            break;
                        }
                    }

                    cur_now = target;
                    check(wheel.now() == cur_now, 279)?;

                    // No remaining live timer may have `deadline <= cur_now`.
                    for entry in &model {
                        if let Some((_, mdl, _)) = *entry {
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
                if let Some((_, dl, _)) = *entry {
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
    check(os::entropy::read(&mut empty) == Ok(0), 300)?;

    let s1 = Seed::from_os().map_err(|_| 301)?;
    let s2 = Seed::from_os().map_err(|_| 302)?;
    check(s1 != s2, 303)?;
    check(s1.as_bytes() != &[0u8; 32], 304)?;

    if args.startup_random().is_some() {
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
    // `rand::rng` and `rand::dist` are `#[forbid(unsafe_code)]`; run full Monte-Carlo histograms
    // natively while exercising functional invariants cleanly under Miri.
    let bit_samples = if cfg!(miri) { 32usize } else { 40_000usize };
    let mut rng_or = 0u64;
    let mut cc_or = 0u64;
    let mut rng_bits = [0usize; 64];
    let mut cc_bits = [0usize; 64];

    for _ in 0..bit_samples {
        let a = rng.next_u64();
        let b = cc.next_u64();
        rng_or |= a;
        cc_or |= b;

        if !cfg!(miri) {
            for bit in 0..64 {
                rng_bits[bit] += usize::from((a >> bit) & 1 != 0);
                cc_bits[bit] += usize::from((b >> bit) & 1 != 0);
            }
        }
    }

    check(rng_or == u64::MAX && cc_or == u64::MAX, 329)?;
    if !cfg!(miri) {
        let lo = (bit_samples * 45) / 100;
        let hi = (bit_samples * 55) / 100;
        for bit in 0..64 {
            check(rng_bits[bit] >= lo && rng_bits[bit] <= hi, 330)?;
            check(cc_bits[bit] >= lo && cc_bits[bit] <= hi, 331)?;
        }
    }

    // 2. Unbiased Lemire range edge cases & uniformity on non-power-of-2 bound (13).
    check(rng.range_u64(0).is_none(), 332)?;
    check(rng.range_u64(1) == Some(0), 333)?;
    check(rng.range_u32(0).is_none(), 334)?;
    check(rng.range_u32(1) == Some(0), 335)?;
    check(rng.range_inclusive_u64(10, 9).is_none(), 336)?;
    check(rng.range_inclusive_u64(7, 7) == Some(7), 337)?;
    let _ = rng.range_inclusive_u64(0, u64::MAX).ok_or(338)?;

    let range_n = if cfg!(miri) { 64usize } else { 65_000usize };
    let mut buckets = [0usize; 13];
    for _ in 0..range_n {
        let v = rng.range_u64(13).ok_or(339)?;
        check(v < 13, 340)?;
        buckets[usize::try_from(v).unwrap_or(0)] += 1;
    }

    if !cfg!(miri) {
        let exp = range_n / 13;
        let tol = exp / 5 + 20;
        for &c in &buckets {
            check(c + tol >= exp && c <= exp + tol, 341)?;
        }
    }

    // 3. Fisher-Yates shuffle uniformity across all 4! = 24 permutations.
    let shuf_n = if cfg!(miri) { 32usize } else { 24_000usize };
    let mut perm_counts = [0usize; 24];
    for _ in 0..shuf_n {
        let mut arr = [0u8, 1, 2, 3];
        rng.shuffle(&mut arr);
        let code = perm4_index(arr).ok_or(342)?;
        perm_counts[code] += 1;
    }

    if !cfg!(miri) {
        let exp_p = shuf_n / 24;
        let tol_p = exp_p / 3 + 20;
        for &c in &perm_counts {
            check(c + tol_p >= exp_p && c <= exp_p + tol_p, 343)?;
        }
    }

    // 4. chance() boundary and probability check.
    check(!rng.chance(0, 100), 344)?;
    check(!rng.chance(1, 0), 345)?;
    check(rng.chance(100, 100), 346)?;
    check(rng.chance(200, 100), 347)?;
    let chance_n = if cfg!(miri) { 64usize } else { 20_000usize };
    let mut hits = 0usize;

    for _ in 0..chance_n {
        if rng.chance(1, 4) {
            hits += 1;
        }
    }

    if !cfg!(miri) {
        check(
            hits >= (chance_n * 20) / 100 && hits <= (chance_n * 30) / 100,
            348,
        )?;
    }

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
    let zipf_n = if cfg!(miri) { 32usize } else { 60_000usize };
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

    if !cfg!(miri) {
        check(c0 > c1 && c1 > c2 && c2 > zcounts[7], 358)?;
        check(c0 >= (zipf_n * 32) / 100 && c0 <= (zipf_n * 42) / 100, 359)?;
        check(c1 >= (zipf_n * 14) / 100 && c1 <= (zipf_n * 23) / 100, 360)?;
    }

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

    if !cfg!(miri) {
        check(steep_0 > c0, 363)?;
    }

    // Huge population N = 1_000_000_000 works in O(1) space.
    let z_huge = Zipf::new(1_000_000_000, 1.1).map_err(|_| 364)?;
    let huge_n = if cfg!(miri) { 8usize } else { 64usize };
    for _ in 0..huge_n {
        check(z_huge.sample(&mut rng) < 1_000_000_000, 365)?;
    }

    // 6. weighted_index & swarm_weights.
    check(weighted_index(&mut rng, &[]).is_none(), 366)?;
    check(weighted_index(&mut rng, &[0, 0, 0]).is_none(), 367)?;
    check(weighted_index(&mut rng, &[u64::MAX, 1]).is_none(), 368)?;

    let w_n = if cfg!(miri) { 32usize } else { 10_000usize };
    let mut w_hits = [0usize; 3];
    for _ in 0..w_n {
        let idx = weighted_index(&mut rng, &[1, 3, 6]).ok_or(369)?;
        w_hits[idx] += 1;
    }

    if !cfg!(miri) {
        check(w_hits[2] > w_hits[1] && w_hits[1] > w_hits[0], 370)?;
    }

    let sw_n = if cfg!(miri) { 8usize } else { 32usize };
    for _ in 0..sw_n {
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
        .and_then(|()| test_zeroable_time_rand_sys(args))
        .and_then(|()| test_timer_wheel_core(args))
        .and_then(|()| test_timer_wheel_all_levels_and_overflow(args))
        .and_then(|()| test_timer_wheel_regressions_and_fastdiv(args))
        .and_then(|()| test_timer_wheel_differential_swarm(args))
        .and_then(|()| test_rand_determinism_and_os_entropy(args))
        .and_then(|()| test_chacha8_vectors_and_counter_wrap())
        .and_then(|()| test_secure_rng())
        .and_then(|()| test_rand_statistics_and_distributions())
        .and_then(|()| test_zipf_continuity_and_extremes())
        .and_then(|()| test_civil_and_ids())
        .and_then(|()| test_vdso_elf_parser_and_fuzz())
    {
        return carbyne_prop::fail_status("determinism_suite", code);
    }

    if carbyne_sys::write_stdout_all(b"determinism_suite ok\n").is_err() {
        return 1;
    }

    0
}

fn test_zeroable_time_rand_sys(args: ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(128 * 1024, &args).map_err(|_| 400)?;
    let mut arena = map.arena();

    let durations = arena.alloc_zeroed::<Duration>(8).map_err(|_| 401)?;
    check(durations.iter().all(|&d| d == Duration::ZERO), 402)?;

    let instants = arena.alloc_zeroed::<Instant>(8).map_err(|_| 403)?;
    check(instants.iter().all(|&t| t == Instant::EPOCH), 404)?;

    let deadlines = arena.alloc_zeroed::<Deadline>(8).map_err(|_| 405)?;
    check(deadlines.iter().all(|&dl| dl == Deadline::IMMEDIATE), 406)?;

    let timestamps = arena.alloc_zeroed::<UnixTimestamp>(8).map_err(|_| 407)?;
    check(
        timestamps.iter().all(|&ts| ts == UnixTimestamp::UNIX_EPOCH),
        408,
    )?;

    let opt_tokens = arena
        .alloc_zeroed::<Option<TimerToken>>(16)
        .map_err(|_| 409)?;
    check(opt_tokens.iter().all(Option::is_none), 410)?;

    let opt_nz = arena
        .alloc_zeroed::<Option<NonZeroU64>>(8)
        .map_err(|_| 411)?;
    check(opt_nz.iter().all(Option::is_none), 412)?;

    let seeds = arena.alloc_zeroed::<Seed>(4).map_err(|_| 413)?;
    check(seeds.iter().all(|&s| s == Seed::from_bytes([0u8; 32])), 414)?;

    let faults = arena.alloc_zeroed::<PageFaults>(4).map_err(|_| 417)?;
    check(
        faults
            .iter()
            .all(|&pf| pf == PageFaults { minor: 0, major: 0 }),
        418,
    )?;

    let pool = arena.carve_pool::<ZeroSlot>(4).map_err(|_| 419)?;
    let mut leases: [Option<Lease<'_, ZeroSlot>>; 2] = [None, None];
    check(pool.acquire_zeroed(&mut leases) == 2, 420)?;
    let lease = leases[0].as_ref().ok_or(421)?;

    check(
        lease.0 == Instant::EPOCH && lease.1.is_none() && lease.2 == Seed::from_bytes([0u8; 32]),
        422,
    )?;

    Ok(())
}

type ZeroSlot = (Instant, Option<TimerToken>, Seed);

fn test_timer_wheel_regressions_and_fastdiv(args: ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(256 * 1024, &args).map_err(|_| 430)?;
    let mut arena = map.arena();

    // Regression 1: `advance_to` with empty `&mut []` must advance `now` when nothing expires,
    // and stop at `slot_tick` floor without overshooting when an expired timer cannot be emitted.
    {
        let mut scope = arena.checkpoint();
        let mut w = TimerWheel::new_in(&mut scope, 16, Duration::from_nanos(10), Instant::EPOCH)
            .map_err(|_| 431)?;
        let tok = w.schedule(Instant::from_nanos(1_000)).map_err(|_| 432)?;
        check(w.advance_to(Instant::from_nanos(500), &mut []) == 0, 433)?;
        check(w.now() == Instant::from_nanos(500), 434)?;

        check(w.advance_to(Instant::from_nanos(1_200), &mut []) == 0, 435)?;
        check(w.now() == Instant::from_nanos(1_000), 436)?;
        check(w.next_expiry() == Some(Instant::from_nanos(1_000)), 437)?;

        let mut out1 = [TimerToken::DANGLING; 1];
        check(
            w.advance_to(Instant::from_nanos(1_200), &mut out1) == 1,
            438,
        )?;

        check(out1[0] == tok && w.now() == Instant::from_nanos(1_200), 439)?;
    }

    // Regression 2: Partial drain at `slot_tick == target_tick` must NOT advance `now()` past
    // remaining expired timers in that same bucket.
    {
        let mut scope = arena.checkpoint();
        let mut w = TimerWheel::new_in(&mut scope, 16, Duration::from_nanos(100), Instant::EPOCH)
            .map_err(|_| 440)?;
        let _t1 = w.schedule(Instant::from_nanos(110)).map_err(|_| 441)?;
        let _t2 = w.schedule(Instant::from_nanos(120)).map_err(|_| 442)?;
        let t3 = w.schedule(Instant::from_nanos(180)).map_err(|_| 443)?;

        let mut out1 = [TimerToken::DANGLING; 1];
        let n1 = w.advance_to(Instant::from_nanos(150), &mut out1);
        check(n1 == 1, 444)?;
        let next1 = w.next_expiry().ok_or(445)?;
        check(w.now() <= next1, 446)?;

        let n2 = w.advance_to(Instant::from_nanos(150), &mut out1);
        check(n2 == 1, 447)?;
        // Third call sees no remaining `<= 150` timers and advances `now` to `150`.
        let n3 = w.advance_to(Instant::from_nanos(150), &mut out1);
        check(n3 == 0 && w.now() == Instant::from_nanos(150), 448)?;
        check(w.next_expiry() == Some(Instant::from_nanos(180)), 449)?;
        check(w.contains(t3), 450)?;
    }

    // Regression 3: Multi-epoch jump (`> 2 * 2^36` ticks) with `batch_cap = 1` + `Instant::MAX`
    // must cascade into Epoch 1 first (never collapsing intermediate epochs or leaping `now()`
    // past live Epoch 1 timers).
    {
        let mut scope = arena.checkpoint();
        let mut w = TimerWheel::new_in(&mut scope, 16, Duration::NANOSECOND, Instant::EPOCH)
            .map_err(|_| 451)?;
        let e1_a = (1u64 << 36) + 100;
        let e1_b = (1u64 << 36) + 5_000;
        let e2_a = (2u64 << 36) + 77;
        let tok_e1_a = w.schedule(Instant::from_nanos(e1_a)).map_err(|_| 452)?;
        let tok_e1_b = w.schedule(Instant::from_nanos(e1_b)).map_err(|_| 453)?;
        let tok_e2_a = w.schedule(Instant::from_nanos(e2_a)).map_err(|_| 454)?;
        let tok_never = w.schedule(Instant::MAX).map_err(|_| 455)?;

        let target = Instant::from_nanos((2u64 << 36) + 500);
        let mut out1 = [TimerToken::DANGLING; 1];

        check(
            w.advance_to(target, &mut out1) == 1 && out1[0] == tok_e1_a,
            456,
        )?;

        check(w.now() <= w.next_expiry().ok_or(457)?, 458)?;

        check(
            w.advance_to(target, &mut out1) == 1 && out1[0] == tok_e1_b,
            459,
        )?;

        check(w.now() <= w.next_expiry().ok_or(460)?, 461)?;

        check(
            w.advance_to(target, &mut out1) == 1 && out1[0] == tok_e2_a,
            462,
        )?;

        check(
            w.advance_to(target, &mut out1) == 0 && w.now() == target,
            463,
        )?;

        check(w.len() == 1 && w.contains(tok_never), 464)?;
    }

    // FastDivU64 exact boundary sweep across powers of two, primes, and 64-bit extremes.
    let tricky_ticks = [
        1u64,
        2,
        3,
        7,
        63,
        64,
        65,
        1_000_003,
        (1u64 << 32) - 1,
        1u64 << 32,
        (1u64 << 32) + 1,
        u64::MAX / 3,
        u64::MAX - 1,
        u64::MAX,
    ];

    for &tick in &tricky_ticks {
        let mut scope = arena.checkpoint();
        let mut w = TimerWheel::new_in(&mut scope, 8, Duration::from_nanos(tick), Instant::EPOCH)
            .map_err(|_| 465)?;
        let mut out = [TimerToken::DANGLING; 4];

        let boundary = tick.saturating_mul(3);
        let tok = w.schedule(Instant::from_nanos(boundary)).map_err(|_| 466)?;
        if boundary > 0 {
            check(
                w.advance_to(Instant::from_nanos(boundary - 1), &mut out) == 0,
                467,
            )?;
        }

        check(
            w.advance_to(Instant::from_nanos(boundary), &mut out) == 1 && out[0] == tok,
            468,
        )?;
    }

    Ok(())
}

fn test_secure_rng() -> Result<(), i32> {
    // Expected bytes come from `openssl enc -chacha20` with a zero IV. Each call after the first
    // is keyed with the first 32 bytes of the call before it.
    const FIRST: [u8; 5] = [0x2b, 0x23, 0xcc, 0xe7, 0xa2];
    const SECOND: [u8; 100] = [
        0x2d, 0x41, 0xa5, 0x9c, 0x90, 0xe4, 0x1a, 0x8e, 0x7a, 0x4d, 0xcc, 0xaa, 0x1c, 0x46, 0x06,
        0x99, 0x83, 0xb1, 0xa3, 0x33, 0xce, 0x25, 0x71, 0x9e, 0xc3, 0x43, 0x77, 0x68, 0xab, 0x57,
        0xfa, 0x42, 0xba, 0x3d, 0x01, 0x21, 0x89, 0x30, 0xe5, 0x5e, 0x8a, 0xc9, 0x59, 0xc0, 0xb4,
        0x47, 0x72, 0xf7, 0x05, 0x76, 0x21, 0xc3, 0x09, 0xf5, 0x05, 0x35, 0x49, 0x68, 0x28, 0xea,
        0x3b, 0x8c, 0xba, 0x1b, 0x68, 0x82, 0xde, 0xff, 0xb7, 0xec, 0x6a, 0x53, 0xc7, 0xe5, 0x82,
        0xa7, 0xf9, 0x62, 0x7d, 0x57, 0x6b, 0xd6, 0x94, 0xa4, 0xed, 0x5f, 0xe5, 0x47, 0x91, 0x6b,
        0xe8, 0xd5, 0xf7, 0x28, 0x4c, 0xeb, 0xf3, 0xa6, 0x3f, 0x6d,
    ];

    let mut seq_key = [0u8; 32];
    for (b, i) in seq_key.iter_mut().zip(0u8..) {
        *b = i;
    }

    let mut rng = SecureRng::from_seed(Seed::from_bytes(seq_key));
    let mut first = [0u8; 5];
    rng.fill_bytes(&mut first);
    check(first == FIRST, 520)?;
    let mut second = [0u8; 100];
    rng.fill_bytes(&mut second);
    check(second == SECOND, 521)?;
    let mut child = rng.fork();
    check(child.next_u64() == 0x3664_2e7a_3141_e814, 522)?;
    check(rng.next_u32() == 0x0fa2_eb64, 523)?;

    // Code generic over `RngCore`, such as retry backoff, draws the same bytes.
    let mut direct = SecureRng::from_seed(Seed::from_bytes(seq_key));
    let mut generic = SecureRng::from_seed(Seed::from_bytes(seq_key));
    let generic: &mut dyn RngCore = &mut generic;
    check(generic.next_u64() == direct.next_u64(), 529)?;
    generic.fill_bytes(&mut first);
    let mut want = [0u8; 5];
    direct.fill_bytes(&mut want);
    check(first == want, 530)?;

    // Every length is a prefix of the longest one and leaves the generator in the same state.
    let seed = Seed::from_u64(0x5EC0_4E00);
    let mut longest = [0u8; 200];
    let mut whole = SecureRng::from_seed(seed);
    whole.fill_bytes(&mut longest);
    let after = whole.next_u64();
    for len in 0..=longest.len() {
        let mut out = [0u8; 200];
        let mut part = SecureRng::from_seed(seed);
        part.fill_bytes(&mut out[..len]);
        check(out[..len] == longest[..len], 524)?;
        check(out[len..].iter().all(|&b| b == 0), 525)?;
        check(part.next_u64() == after, 526)?;
    }

    let mut os_a = SecureRng::from_os().map_err(|_| 527)?;
    let mut os_b = SecureRng::from_os().map_err(|_| 527)?;
    check(os_a.next_u64() != os_b.next_u64(), 528)
}

fn test_chacha8_vectors_and_counter_wrap() -> Result<(), i32> {
    // 1. Canonical DJB ChaCha8 all-zero test vector (`key = [0; 32], counter = 0, stream = 0`).
    let mut zero_cc = ChaCha8Rng::from_seed(Seed::from_bytes([0u8; 32]));
    let expected_zero_u64: [u64; 8] = [
        0xd640_5f89_2fef_003e,
        0xa1a5_091f_e8b8_5b7f,
        0x3b7f_9ace_c30e_842c,
        0x1e1a_71ef_88e1_1b18,
        0x416f_21b9_72e1_4c98,
        0x1956_6d45_6753_449f,
        0x01b0_86da_a342_4a31,
        0x42fe_0c0e_b8fd_7b38,
    ];

    for &want in &expected_zero_u64 {
        check(zero_cc.next_u64() == want, 500)?;
    }

    // 2. Sequential key `[0..32]`, `counter = 1`, `stream = 0x0102_0304_0506_0708` across both
    // single-block and 4-block SIMD paths.
    let mut seq_key = [0u8; 32];
    for (i, b) in seq_key.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    let mut seq_cc = ChaCha8Rng::with_stream(Seed::from_bytes(seq_key), 0x0102_0304_0506_0708);
    seq_cc.set_block_counter(1);
    let mut big_out = [0u8; 320]; // exercises 4-block SIMD (256B) + 1-block SIMD (64B)
    seq_cc.fill_bytes(&mut big_out);

    let expected_seq_u64: [u64; 8] = [
        0x8ab0_5f1f_0117_91f9,
        0x62c8_59ce_f0e0_79d5,
        0x330e_40dd_de86_d15b,
        0xdbc6_97c2_7a28_997c,
        0x3abb_5594_6f66_4e43,
        0xff6b_47d5_e88b_8152,
        0xea23_e9b3_4b57_f800,
        0xfa92_42fe_13b2_e855,
    ];

    for (idx, &want) in expected_seq_u64.iter().enumerate() {
        let got = u64::from_le_bytes(big_out[idx * 8..(idx + 1) * 8].try_into().unwrap_or([0; 8]));
        check(got == want, 501)?;
    }

    // 3. Regression: `ChaCha8Rng::block_counter()` must equal `initial + bytes_consumed / 64`
    // at every partial byte offset, and `set_block_counter` must round-trip cleanly.
    let seed = Seed::from_u64(0x55aa_1234_9876_fedc);
    let mut reader = ChaCha8Rng::from_seed(seed);
    check(reader.block_counter() == 0, 502)?;
    let _ = reader.next_u64();
    check(reader.block_counter() == 0, 503)?;
    let _ = reader.next_u32();
    check(reader.block_counter() == 0, 504)?;

    let mut step_rng = ChaCha8Rng::from_seed(seed);
    let mut consumed = 0usize;
    let mut scratch = [0u8; 300];

    for &step in &[1usize, 7, 16, 39, 1, 63, 2, 127, 256, 13, 64] {
        step_rng.fill_bytes(&mut scratch[..step]);
        consumed += step;
        check(step_rng.block_counter() == (consumed / 64) as u64, 505)?;
    }

    // 4. `u32::MAX -> u32::MAX + 1` carry and `u64::MAX -> 0` wraparound equivalence between
    // 4-block SIMD (`fill_bytes(&mut [0; 512])`) and 1-byte incremental reads.
    for &start_ctr in &[u64::from(u32::MAX) - 1, u64::MAX - 2] {
        let mut bulk = ChaCha8Rng::with_stream(seed, 0xcafe_f00d_1234_5678);
        bulk.set_block_counter(start_ctr);
        let mut bulk_bytes = [0u8; 512];
        bulk.fill_bytes(&mut bulk_bytes);

        let mut single = ChaCha8Rng::with_stream(seed, 0xcafe_f00d_1234_5678);
        single.set_block_counter(start_ctr);
        let mut single_bytes = [0u8; 512];
        for chunk in single_bytes.chunks_mut(17) {
            single.fill_bytes(chunk);
        }

        check(bulk_bytes == single_bytes, 506)?;
        check(bulk.block_counter() == start_ctr.wrapping_add(8), 507)?;
        check(single.block_counter() == start_ctr.wrapping_add(8), 508)?;
    }

    // 5. `fill_u64` equivalence with `next_u64` for both `Rng` and `ChaCha8Rng`.
    let mut r_a = Rng::from_u64(99);
    let mut r_b = Rng::from_u64(99);
    let mut r_words = [0u64; 37];
    r_a.fill_u64(&mut r_words);
    for &w in &r_words {
        check(w == r_b.next_u64(), 509)?;
    }

    let mut c_a = ChaCha8Rng::from_u64(99);
    let mut c_b = ChaCha8Rng::from_u64(99);
    let mut c_words = [0u64; 69];
    c_a.fill_u64(&mut c_words);
    for &w in &c_words {
        check(w == c_b.next_u64(), 510)?;
    }

    Ok(())
}

#[allow(clippy::cast_precision_loss)]
fn test_zipf_continuity_and_extremes() -> Result<(), i32> {
    let mut rng = Rng::from_u64(0xace1_2468_bdf0_1357);

    // 1. Regression: smooth continuity across `skew = 1.0 ± eps` (including `1.0 ± 1.01e-12`,
    // right outside the old `1e-12` harmonic threshold where catastrophic cancellation occurred)
    // and across mode boundaries `0.5` and `1.5`.
    let near_one_skews = [1.0 - 1e-6, 1.0 - 1.01e-12, 1.0, 1.0 + 1.01e-12, 1.0 + 1e-6];
    let samples = if cfg!(miri) { 8usize } else { 50_000usize };
    // Exact P(0) for N=16, s=1.0: 1 / H_16 = 1 / 3.3807289932289932 = 0.29579419...
    let want_p0 = 0.295_794_19;
    let tol = 0.01;

    for &s in &near_one_skews {
        let z = Zipf::new(16, s).map_err(|_| 530)?;
        let mut hits0 = 0usize;
        for _ in 0..samples {
            let k = z.sample(&mut rng);
            check(k < 16, 531)?;
            if k == 0 {
                hits0 += 1;
            }
        }

        if !cfg!(miri) {
            let got_p0 = (hits0 as f64) / (samples as f64);
            check((got_p0 - want_p0).abs() <= tol, 532)?;
        }
    }

    // 2. Mode transitions (`0.0`, tiny `1e-12`, `0.49`, `0.5`, `0.51`, `1.49`, `1.5`, `1.51`,
    // steep `25.0`, and extreme `200.0`) + huge `n` ULP boundaries up to `u64::MAX`.
    let extreme_skews = [0.0, 1e-12, 0.49, 0.5, 0.51, 1.49, 1.5, 1.51, 25.0, 200.0];
    let extreme_ns = [
        2u64,
        (1u64 << 51) - 1,
        1u64 << 51,
        (1u64 << 51) + 1,
        (1u64 << 52) + 1,
        (1u64 << 53) + 3,
        u64::MAX - 1,
        u64::MAX,
    ];

    let draws_per_pair = if cfg!(miri) { 1usize } else { 32usize };
    for &n in &extreme_ns {
        for &s in &extreme_skews {
            let z = Zipf::new(n, s).map_err(|_| 533)?;
            for _ in 0..draws_per_pair {
                check(z.sample(&mut rng) < n, 534)?;
            }
        }
    }

    // 3. `swarm_weights` with `min_active == N` completes in deterministic O(N) steps.
    let all_active = swarm_weights::<32>(&mut rng, 32, 50);
    check(all_active.iter().all(|&w| (1..=50).contains(&w)), 535)?;

    Ok(())
}

/// Builds a synthetic 8-byte-aligned ELF64 vDSO image in `buf` for both positive (`DT_HASH`
/// and `DT_GNU_HASH`-only) and adversarial negative/fuzz tests (including under Miri!).
#[cfg(target_os = "linux")]
fn build_synthetic_vdso_elf(use_gnu_hash_only: bool) -> ([u64; 128], usize) {
    #[cfg(target_arch = "x86_64")]
    const EM_ARCH: u16 = 62;
    #[cfg(target_arch = "aarch64")]
    const EM_ARCH: u16 = 183;

    #[cfg(target_arch = "x86_64")]
    const SYM_NAME: &[u8] = b"__vdso_clock_gettime";
    #[cfg(target_arch = "aarch64")]
    const SYM_NAME: &[u8] = b"__kernel_clock_gettime";

    const FN_OFF: usize = 0x300;
    let mut words = [0u64; 128]; // 1024 bytes, 8-byte aligned

    let put_bytes = |words_buf: &mut [u64; 128], off: usize, src: &[u8]| {
        for (i, &b) in src.iter().enumerate() {
            let idx = off + i;
            let w_i = idx / 8;
            let shift = (idx % 8) * 8;
            words_buf[w_i] &= !(0xffu64 << shift);
            words_buf[w_i] |= u64::from(b) << shift;
        }
    };

    let put_u16 = |w: &mut [u64; 128], off: usize, v: u16| put_bytes(w, off, &v.to_le_bytes());
    let put_u32 = |w: &mut [u64; 128], off: usize, v: u32| put_bytes(w, off, &v.to_le_bytes());
    let put_u64 = |w: &mut [u64; 128], off: usize, v: u64| put_bytes(w, off, &v.to_le_bytes());

    // Elf64_Ehdr at 0x00 (64 bytes), phdr at 0x40 (2 * 56 = 112 bytes -> 0x00..0xb0)
    put_bytes(&mut words, 0, b"\x7fELF\x02\x01\x01\x00");
    put_u16(&mut words, 16, 3); // ET_DYN
    put_u16(&mut words, 18, EM_ARCH);
    put_u32(&mut words, 20, 1);
    put_u64(&mut words, 32, 64); // e_phoff
    put_u16(&mut words, 52, 64); // e_ehsize
    put_u16(&mut words, 54, 56); // e_phentsize
    put_u16(&mut words, 56, 2); // e_phnum = 2 (PT_LOAD + PT_DYNAMIC)

    // Phdr[0]: PT_LOAD at 0x40 (`p_offset = 0`, `p_vaddr = 0`, `p_filesz = p_memsz = 0x380`, `PF_R | PF_X = 5`)
    put_u32(&mut words, 0x40, 1);
    put_u32(&mut words, 0x44, 5);
    put_u64(&mut words, 0x48, 0);
    put_u64(&mut words, 0x50, 0);
    put_u64(&mut words, 0x60, 0x380);
    put_u64(&mut words, 0x68, 0x380);
    put_u64(&mut words, 0x70, 4096);

    // Phdr[1]: PT_DYNAMIC at 0x78 (`p_offset = 0x100`, `p_vaddr = 0x100`, `p_filesz = p_memsz = 0x80`)
    put_u32(&mut words, 0x78, 2);
    put_u32(&mut words, 0x7c, 4);
    put_u64(&mut words, 0x80, 0x100);
    put_u64(&mut words, 0x88, 0x100);
    put_u64(&mut words, 0x98, 0x80);
    put_u64(&mut words, 0xa0, 0x80);
    put_u64(&mut words, 0xa8, 8);

    // Symtab at 0x180 (2 entries * 24B = 48B): Sym[0] = STN_UNDEF, Sym[1] = target function
    put_u32(&mut words, 0x198, 1); // st_name = 1
    put_bytes(&mut words, 0x19c, &[0x12, 0x00]); // STB_GLOBAL | STT_FUNC
    put_u16(&mut words, 0x19e, 1); // st_shndx = 1
    put_u64(&mut words, 0x1a0, FN_OFF as u64);
    put_u64(&mut words, 0x1a8, 16);

    // Strtab at 0x1c0: `\0` + SYM_NAME + `\0`
    let strsz = 1 + SYM_NAME.len() + 1;
    put_bytes(&mut words, 0x1c1, SYM_NAME);

    // SysV DT_HASH at 0x200 (`nbucket = 1, nchain = 2, bucket[0] = 1, chains = [0, 0]`)
    put_u32(&mut words, 0x200, 1);
    put_u32(&mut words, 0x204, 2);
    put_u32(&mut words, 0x208, 1);
    put_u32(&mut words, 0x20c, 0);
    put_u32(&mut words, 0x210, 0);

    // DT_GNU_HASH at 0x240 (`nbuckets = 1, symoffset = 1, bloom_size = 1, shift2 = 0`)
    let mut gh = 5381u32;
    for &b in SYM_NAME {
        gh = gh
            .wrapping_shl(5)
            .wrapping_add(gh)
            .wrapping_add(u32::from(b));
    }

    put_u32(&mut words, 0x240, 1);
    put_u32(&mut words, 0x244, 1);
    put_u32(&mut words, 0x248, 1);
    put_u32(&mut words, 0x24c, 0);
    put_u64(&mut words, 0x250, u64::MAX); // bloom[0]
    put_u32(&mut words, 0x258, 1); // buckets[0] = sym 1
    put_u32(&mut words, 0x25c, gh | 1); // chain[0] = hash | end_bit

    // Dynamic table at 0x100
    put_u64(&mut words, 0x100, 5); // DT_STRTAB
    put_u64(&mut words, 0x108, 0x1c0);
    put_u64(&mut words, 0x110, 6); // DT_SYMTAB
    put_u64(&mut words, 0x118, 0x180);
    put_u64(&mut words, 0x120, 10); // DT_STRSZ
    put_u64(&mut words, 0x128, strsz as u64);
    put_u64(&mut words, 0x130, 11); // DT_SYMENT
    put_u64(&mut words, 0x138, 24);

    if use_gnu_hash_only {
        put_u64(&mut words, 0x140, 0x6fff_fef5); // DT_GNU_HASH
        put_u64(&mut words, 0x148, 0x240);
    } else {
        put_u64(&mut words, 0x140, 4); // DT_HASH
        put_u64(&mut words, 0x148, 0x200);
    }

    put_u64(&mut words, 0x150, 0); // DT_NULL

    (words, FN_OFF)
}

#[cfg(target_os = "linux")]
fn words_as_bytes(words: &[u64; 128], out: &mut [u8; 1024]) {
    for (chunk, &w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words.iter()) {
        *chunk = w.to_le_bytes();
    }
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct AlignedElfBuf([u8; 1024]);

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
const fn test_vdso_elf_parser_and_fuzz() -> Result<(), i32> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn test_vdso_elf_parser_and_fuzz() -> Result<(), i32> {
    // 1. Valid SysV `DT_HASH` ELF64 vDSO resolves to exact `FN_OFF`.
    let (sysv_words, want_off) = build_synthetic_vdso_elf(false);
    let mut sysv = AlignedElfBuf([0u8; 1024]);
    words_as_bytes(&sysv_words, &mut sysv.0);
    check(os::linux::__probe_vdso_elf(&sysv.0) == Some(want_off), 550)?;

    // 2. Valid `DT_GNU_HASH`-only ELF64 vDSO resolves to exact `FN_OFF`.
    let (gnu_words, _) = build_synthetic_vdso_elf(true);
    let mut gnu = AlignedElfBuf([0u8; 1024]);
    words_as_bytes(&gnu_words, &mut gnu.0);
    check(os::linux::__probe_vdso_elf(&gnu.0) == Some(want_off), 551)?;

    // 3. Unaligned base pointer (`&sysv.0[1..]`) must be rejected without UB.
    check(os::linux::__probe_vdso_elf(&sysv.0[1..]).is_none(), 552)?;

    // 4. Non-executable `PT_LOAD` (`PF_X` cleared) must be rejected.
    let mut no_exec = AlignedElfBuf(sysv.0);
    no_exec.0[0x44] = 4; // PF_R only
    check(os::linux::__probe_vdso_elf(&no_exec.0).is_none(), 553)?;

    // 5. Function offset pointing into an unmapped gap beyond `PT_LOAD` `p_filesz` must be rejected.
    let mut gap_fn = AlignedElfBuf(sysv.0);
    gap_fn.0[0x1a0..0x1a8].copy_from_slice(&0x390u64.to_le_bytes());
    check(os::linux::__probe_vdso_elf(&gap_fn.0).is_none(), 554)?;

    // 6. Cyclic `DT_HASH` chain (`chains[1] = 1` self-loop, wrong symbol name) must terminate cleanly.
    let mut cyclic = AlignedElfBuf(sysv.0);
    cyclic.0[0x1c2] ^= 0xff; // corrupt symbol name
    cyclic.0[0x210..0x214].copy_from_slice(&1u32.to_le_bytes()); // self-loop on sym 1
    check(os::linux::__probe_vdso_elf(&cyclic.0).is_none(), 555)?;

    // 7. Truncated slices `0..0x300` must never read out of bounds (verified under Miri!).
    let step = if cfg!(miri) { 29usize } else { 3usize };
    let mut len = 0usize;
    while len <= 0x300 {
        check(os::linux::__probe_vdso_elf(&sysv.0[..len]).is_none(), 556)?;
        len += step;
    }

    // 8. Deterministic mutation fuzzer over both SysV and GNU-hash ELF64 images (runs under Miri!).
    let mut rng = Rng::from_u64(0xf022_ed00_2026_0001);
    let fuzz_iters = if cfg!(miri) { 32usize } else { 2_000usize };
    let mut mutated_sysv = AlignedElfBuf(sysv.0);
    let mut mutated_gnu = AlignedElfBuf(gnu.0);

    for iter in 0..fuzz_iters {
        let (orig, work) = if (iter & 1) == 0 {
            (&sysv.0, &mut mutated_sysv.0)
        } else {
            (&gnu.0, &mut mutated_gnu.0)
        };

        let mutations = rng.range_usize(6).unwrap_or(0) + 1;
        let mut touched = [0usize; 6];
        for slot in touched.iter_mut().take(mutations) {
            let pos = rng.range_usize(work.len()).unwrap_or(0);
            *slot = pos;
            work[pos] ^= (rng.next_u32() & 0xff) as u8;
        }

        let slice_len = rng.range_usize(work.len()).unwrap_or(0) + 1;
        let res = os::linux::__probe_vdso_elf(&work[..slice_len]);
        if let Some(off) = res {
            check(off < slice_len, 557)?;
        }

        for &pos in touched.iter().take(mutations) {
            work[pos] = orig[pos];
        }
    }

    Ok(())
}

fn test_civil_and_ids() -> Result<(), i32> {
    use carbyne_bytes::ByteBuf;
    use carbyne_rand::{IdParseError, Ulid, Uuid};
    use carbyne_time::{
        Date, DateTime, HlcTimestamp, HybridLogicalClock, TimeOfDay, UtcOffset, Weekday,
        format_http_date, parse_http_date, parse_http_date_with_pivot,
    };

    use core::mem::MaybeUninit;

    // 1. Howard Hinnant O(1) civil calendar round-trip across leap centuries & 100k days
    check(Date::is_leap_year(2000) && !Date::is_leap_year(1900), 600)?;
    check(Date::is_leap_year(2024) && !Date::is_leap_year(2100), 601)?;
    check(Date::new(2023, 2, 29).is_none(), 602)?;
    check(Date::new(2024, 2, 29).is_some(), 603)?;
    let epoch = Date::new(1970, 1, 1).ok_or(604)?;

    check(
        epoch.days_since_unix_epoch() == 0 && epoch.weekday() == Weekday::Thu,
        605,
    )?;

    let span = if cfg!(miri) { 400i64 } else { 150_000i64 };
    let mut prev_date = Date::from_days_since_unix_epoch(-span).ok_or(606)?;
    let mut d = -span + 1;

    while d <= span {
        let cur = Date::from_days_since_unix_epoch(d).ok_or(607)?;
        check(cur.days_since_unix_epoch() == d, 608)?;
        check(cur > prev_date, 609)?;
        prev_date = cur;
        d += if cfg!(miri) { 17 } else { 1 };
    }

    // 2. RFC 3339 format + parse round-trip (UTC, fractional nanos, +/- offsets)
    let dt = DateTime::parse_rfc3339(b"2026-12-05T15:33:21.123456789-05:00").map_err(|_| 610)?;
    check(
        dt.date == Date::new(2026, 12, 5).ok_or(611)?
            && dt.time == TimeOfDay::new(15, 33, 21, 123_456_789).ok_or(612)?
            && dt.offset == UtcOffset::from_hm(true, 5, 0).ok_or(613)?,
        614,
    )?;

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    dt.format_rfc3339(&mut buf).map_err(|_| 615)?;

    check(
        buf.as_bytes() == b"2026-12-05T15:33:21.123456789-05:00",
        616,
    )?;

    let unix_ts = dt.to_unix().ok_or(617)?;
    let utc = DateTime::from_unix_utc(unix_ts).ok_or(618)?;
    check(utc.time.hour() == 20 && utc.time.minute() == 33, 619)?;
    buf.clear();
    utc.format_rfc3339(&mut buf).map_err(|_| 620)?;
    check(buf.as_bytes() == b"2026-12-05T20:33:21.123456789Z", 621)?;

    check(
        DateTime::parse_rfc3339(b"2026-02-30T00:00:00Z").is_err(),
        622,
    )?;

    // 3. RFC 9110 HTTP-Date: all 3 formats must parse to the exact same UnixTimestamp
    let t_imf = parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT").map_err(|_| 625)?;
    let t_850 = parse_http_date(b"Sunday, 06-Nov-94 08:49:37 GMT").map_err(|_| 626)?;
    let t_asc = parse_http_date(b"Sun Nov  6 08:49:37 1994").map_err(|_| 627)?;

    check(
        t_imf == t_850 && t_850 == t_asc && t_imf.secs() == 784_111_777,
        628,
    )?;

    let formatted = format_http_date(t_imf).ok_or(629)?;
    check(&formatted == b"Sun, 06 Nov 1994 08:49:37 GMT", 630)?;
    check(parse_http_date(b"garbage date").is_err(), 631)?;

    // 4. Hybrid Logical Clock monotonicity & causal merge
    let mut hlc = HybridLogicalClock::new();
    let t1 = hlc.tick(1000).ok_or(632)?;
    let t2 = hlc.tick(1000).ok_or(633)?;
    let t3 = hlc.tick(999).ok_or(634)?; // wall clock went backwards

    check(
        t1 < t2 && t2 < t3 && t3.physical_ms() == 1000 && t3.logical() == 2,
        635,
    )?;

    let remote = HlcTimestamp::new(1050, 7).ok_or(636)?;
    let t4 = hlc.observe(1001, remote).ok_or(637)?;
    check(
        t4 > remote && t4.physical_ms() == 1050 && t4.logical() == 8,
        638,
    )?;

    // 5. UUID v4, v7, monotonic v7 & parsing
    let mut rng = SecureRng::from_seed(Seed::from_u64(0xCAFE_BABE_1234_5678));
    let u4 = Uuid::new_v4(&mut rng);
    check(u4.version() == 4 && (u4.as_bytes()[8] & 0xC0) == 0x80, 640)?;
    let u4_str = u4.format_hyphenated();
    let u4_parsed =
        Uuid::parse_str(core::str::from_utf8(&u4_str).map_err(|_| 641)?).map_err(|_| 642)?;
    check(u4_parsed == u4, 643)?;
    let u4_simple = u4.format_simple();

    check(
        Uuid::parse_str(core::str::from_utf8(&u4_simple).map_err(|_| 644)?).map_err(|_| 645)? == u4,
        646,
    )?;

    check(
        Uuid::parse_str("urn:uuid:00000000-0000-0000-0000-000000000000") == Ok(Uuid::NIL),
        647,
    )?;

    check(
        Uuid::parse_str("{ffffffff-ffff-ffff-ffff-ffffffffffff}") == Ok(Uuid::MAX),
        648,
    )?;

    let ts_id = UnixTimestamp::from_millis(1_700_000_000_123);
    let mut prev_v7 = Uuid::new_v7(ts_id, &mut rng);
    check(
        prev_v7.version() == 7 && prev_v7.timestamp_ms_v7() == 1_700_000_000_123,
        649,
    )?;

    // Review #1 L2, L1, M8 regressions
    check(
        Weekday::from_days_since_unix_epoch(i64::MAX)
            == Weekday::from_days_since_unix_epoch(i64::MAX % 7),
        660,
    )?;

    check(UtcOffset::from_seconds(90).is_none(), 661)?;
    check(UtcOffset::from_seconds(-3600).is_some(), 662)?;
    let leap = DateTime::parse_rfc3339(b"2016-12-31T23:59:60Z").map_err(|_| 663)?;
    check(leap.time.second() == 59, 664)?;

    // Review #1 M4 & L4 regressions: RFC 850 rolling 50-year pivot & strict full weekday name
    let pivot_2095 = DateTime {
        date: Date::new(2095, 1, 1).ok_or(665)?,
        time: TimeOfDay::MIDNIGHT,
        offset: UtcOffset::UTC,
    }
    .to_unix()
    .ok_or(666)?;
    let t_2105 = parse_http_date_with_pivot(b"Monday, 05-Jan-05 00:00:00 GMT", pivot_2095)
        .map_err(|_| 667)?;
    check(
        DateTime::from_unix_utc(t_2105).ok_or(668)?.date.year() == 2105,
        669,
    )?;

    check(
        parse_http_date(b"Blahday, 06-Nov-94 08:49:37 GMT").is_err(),
        670,
    )?;

    // Review #1 M5 regression: bounded HLC drift rejects far-future remote timestamp without mutating state
    let before_hlc = hlc.last();
    let far_future = HlcTimestamp::new(100_000, 0).ok_or(671)?;
    check(hlc.observe_bounded(1050, far_future, 5_000).is_none(), 672)?;
    check(hlc.last() == before_hlc, 673)?;

    // Review #1 M2, L3, L8 regressions: UUIDv7 monotonic Option/non-v7/exhaustion, u48 saturation, URN/braced parsing
    check(
        Uuid::parse_str("URN:UUID:00000000-0000-0000-0000-000000000000") == Ok(Uuid::NIL),
        674,
    )?;

    check(
        Uuid::parse_str("urn:uuid:00000000000000000000000000000000").is_err(),
        675,
    )?;

    check(
        Uuid::parse_str("{00000000000000000000000000000000}").is_err(),
        676,
    )?;

    check(Uuid::new_v7_monotonic(ts_id, u4, &mut rng).is_none(), 677)?;
    let max_v7 = Uuid::from_bytes([
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF,
    ]);

    check(
        Uuid::new_v7_monotonic(ts_id, max_v7, &mut rng).is_none(),
        678,
    )?;

    let huge_ts = UnixTimestamp::from_secs(i64::MAX / 2);
    check(
        Uuid::new_v7(huge_ts, &mut rng).timestamp_ms_v7() == 0xFFFF_FFFF_FFFF,
        679,
    )?;

    for _ in 0..32 {
        let next_v7 = Uuid::new_v7_monotonic(ts_id, prev_v7, &mut rng).ok_or(650)?;
        check(next_v7 > prev_v7 && next_v7.version() == 7, 650)?;
        prev_v7 = next_v7;
    }

    // 6. ULID generation, monotonicity, Crockford Base32 round-trip & overflow rejection
    let mut prev_ulid = Ulid::new(ts_id, &mut rng);
    check(prev_ulid.timestamp_ms() == 1_700_000_000_123, 651)?;
    let ulid_buf = prev_ulid.format_str();
    let ulid_parsed =
        Ulid::parse_str(core::str::from_utf8(&ulid_buf).map_err(|_| 652)?).map_err(|_| 653)?;
    check(ulid_parsed == prev_ulid, 654)?;

    for _ in 0..32 {
        let next = Ulid::new_monotonic(ts_id, prev_ulid, &mut rng).ok_or(655)?;
        check(
            next > prev_ulid && next.format_str() > prev_ulid.format_str(),
            656,
        )?;

        prev_ulid = next;
    }

    check(
        Ulid::parse_str("7ZZZZZZZZZZZZZZZZZZZZZZZZZ") == Ok(Ulid::from_u128(u128::MAX)),
        657,
    )?;

    check(
        Ulid::parse_str("80000000000000000000000000") == Err(IdParseError::Overflow),
        658,
    )?;

    Ok(())
}
