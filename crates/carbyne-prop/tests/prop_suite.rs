#![no_std]
#![no_main]
#![deny(unsafe_code)]

use carbyne_prop::{
    DEFAULT_SEED, PropConfig, PropFailure, PropRng, PropRunner, Shrink, shrink_seq,
    shrink_seq_with_simplify, shrink_value,
};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn test_rng_determinism_and_ranges() -> Result<(), i32> {
    let mut a = PropRng::from_seed(0);
    let mut b = PropRng::from_seed(0);
    for _ in 0..64 {
        check(a.next_u64() == b.next_u64(), 1)?;
    }

    let mut d1 = PropRng::derive(DEFAULT_SEED, "alpha", 7);
    let mut d2 = PropRng::derive(DEFAULT_SEED, "alpha", 7);
    let mut d3 = PropRng::derive(DEFAULT_SEED, "beta", 7);
    let mut d4 = PropRng::derive(DEFAULT_SEED, "alpha", 8);
    let v1 = d1.next_u64();
    check(v1 == d2.next_u64(), 2)?;
    check(v1 != d3.next_u64(), 3)?;
    check(v1 != d4.next_u64(), 4)?;

    let mut r = PropRng::from_seed(0x1234_5678);
    check(r.range_u64(0) == 0, 5)?;
    check(r.range_u64(1) == 0, 6)?;
    let mut seen = [false; 7];
    for _ in 0..256 {
        let v = r.range_usize(7);
        check(v < 7, 7)?;
        seen[v] = true;
    }
    for s in seen {
        check(s, 8)?;
    }

    check(r.range_inclusive_u64(5, 5) == 5, 9)?;
    check(r.range_inclusive_u64(9, 3) == 9, 10)?;
    for _ in 0..64 {
        let v = r.range_inclusive_u64(10, 15);
        check((10..=15).contains(&v), 11)?;
    }

    let mut buf = [0u8; 19];
    r.fill_bytes(&mut buf);
    check(buf.iter().any(|&b| b != 0), 12)?;

    let mut arr = [0u32, 1, 2, 3, 4, 5, 6, 7];
    r.shuffle(&mut arr);
    let mut mask = 0u32;
    for &x in &arr {
        mask |= 1u32 << x;
    }
    check(mask == 0xFF, 13)?;

    let mut f1 = r.fork(1);
    let mut f2 = r.fork(2);
    check(f1.next_u64() != f2.next_u64(), 14)?;
    check(!r.chance(0, 10), 15)?;
    check(!r.chance(5, 0), 16)?;
    check(r.chance(10, 10), 17)?;

    Ok(())
}

fn test_config_parsing() -> Result<(), i32> {
    let mut cfg = PropConfig::default_config();
    check(cfg.seed == DEFAULT_SEED, 20)?;
    check(cfg.scale == 1, 21)?;
    check(cfg.should_run("anything"), 22)?;

    cfg.apply_arg(b"--prop-seed=0xDEAD_BEEF_1234");
    cfg.apply_arg(b"--prop-case=42");
    cfg.apply_arg(b"--prop-scale=5");
    cfg.apply_arg(b"--prop-filter=lpm");
    cfg.apply_arg(b"--prop-shrink-budget=99");

    check(cfg.seed == 0xDEAD_BEEF_1234, 23)?;
    check(cfg.single_case == Some(42), 24)?;
    check(cfg.scale == 5, 25)?;
    check(cfg.shrink_budget == 99, 26)?;
    check(cfg.should_run("lpm_ipv4"), 27)?;
    check(!cfg.should_run("btree_model"), 28)?;
    check(cfg.case_range(100, 10) == (42, 43), 29)?;

    cfg.single_case = None;
    let (s, e) = cfg.case_range(10, 3);
    check(s == 0, 30)?;
    if cfg!(miri) {
        check(e == 3, 31)?;
    } else {
        check(e == 50, 32)?;
    }

    cfg.apply_arg(b"--prop-cases=17");
    check(cfg.case_range(10, 3) == (0, 17), 33)?;

    cfg.apply_arg(b"--prop-seed=987654321");
    check(cfg.seed == 987_654_321, 34)?;

    Ok(())
}

fn test_value_shrinking() -> Result<(), i32> {
    // Property fails iff x >= 37.
    let (min_u, err, trials) = shrink_value(10_000u64, 1i32, 256, |x| {
        if x >= 37 { Err(1i32) } else { Ok(()) }
    });
    check(min_u == 37, 40)?;
    check(err == 1, 41)?;
    check(trials > 0, 42)?;

    // Tuple shrinks both components to exact minimal (11, 23).
    let (min_pair, _, _) = shrink_value((900u32, 800u32), 2i32, 512, |(a, b)| {
        if a >= 11 && b >= 23 {
            Err(2i32)
        } else {
            Ok(())
        }
    });
    check(min_pair == (11, 23), 43)?;

    // Signed integer shrinks toward 0 (and positive if both fail).
    let (min_i, _, _) = shrink_value(-500i32, 3i32, 256, |x| {
        if x.abs() >= 19 { Err(3i32) } else { Ok(()) }
    });
    check(min_i == 19, 44)?;

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToyOp {
    Noop,
    Set(u16),
    Trigger(u16),
}

impl Shrink for ToyOp {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        match *self {
            Self::Noop => None,
            Self::Set(v) => v.shrink_step(step).map(Self::Set),
            Self::Trigger(v) => v.shrink_step(step).map(Self::Trigger),
        }
    }
}

fn run_toy_ops(ops: &[ToyOp]) -> Result<(), i32> {
    let mut armed = false;
    for &op in ops {
        match op {
            ToyOp::Set(v) if v >= 10 => armed = true,
            ToyOp::Trigger(v) if armed && v >= 5 => return Err(99),
            ToyOp::Noop | ToyOp::Set(_) | ToyOp::Trigger(_) => {}
        }
    }
    Ok(())
}

fn test_seq_shrinking() -> Result<(), i32> {
    let mut rng = PropRng::from_seed(0xABCD);
    let mut ops = [ToyOp::Noop; 64];
    let mut scratch = [ToyOp::Noop; 64];
    for slot in &mut ops {
        *slot = match rng.range_u32(5) {
            0 => ToyOp::Set(u16::from(rng.next_u8()) % 40),
            1 => ToyOp::Trigger(u16::from(rng.next_u8()) % 20),
            _ => ToyOp::Noop,
        };
    }
    ops[17] = ToyOp::Set(35);
    ops[51] = ToyOp::Trigger(18);

    let err = run_toy_ops(&ops).err().unwrap_or(0);
    check(err == 99, 50)?;

    let out = shrink_seq(&mut ops, &mut scratch, 64, err, 256, run_toy_ops);
    check(out.minimal_len == 2, 51)?;
    check(out.error == 99, 52)?;

    // Now shrink both sequence length AND op parameters.
    let mut ops2 = [ToyOp::Noop; 64];
    ops2[12] = ToyOp::Set(35);
    ops2[44] = ToyOp::Trigger(18);
    let out2 = shrink_seq_with_simplify(
        &mut ops2,
        &mut scratch,
        64,
        99,
        256,
        run_toy_ops,
        Shrink::shrink_step,
    );
    check(out2.minimal_len == 2, 53)?;
    check(ops2[0] == ToyOp::Set(10), 54)?;
    check(ops2[1] == ToyOp::Trigger(5), 55)?;

    Ok(())
}

fn test_runner_and_replay(args: ProcessArgs) -> Result<(), i32> {
    let mut runner = PropRunner::new(args, "carbyne-prop", "prop_suite");
    runner
        .check("self_addition_commutes", 64, 8, |rng| {
            let a = rng.next_u64();
            let b = rng.next_u64();
            check(a.wrapping_add(b) == b.wrapping_add(a), 60)
        })
        .map_err(|_| 61)?;

    // Replay check using isolated config (does not depend on suite CLI args).
    let mut cfg = PropConfig::default_config();
    cfg.seed = 0x7777;
    cfg.single_case = Some(3);
    let mut replay_runner = PropRunner::with_config(cfg, "carbyne-prop", "prop_suite");
    let mut captured = 0u64;
    replay_runner
        .check("replay_probe", 100, 10, |rng| {
            captured = rng.next_u64();
            Ok::<(), i32>(())
        })
        .map_err(|_| 62)?;
    let expected = PropRng::derive(0x7777, "replay_probe", 3).next_u64();
    check(captured == expected, 63)?;
    check(replay_runner.cases_run() == 1, 64)?;

    // Verify failure returns exact (seed, case) without crashing.
    let mut fail_cfg = PropConfig::default_config();
    fail_cfg.seed = 0x1111;
    fail_cfg.single_case = Some(5);
    fail_cfg.quiet = true;
    let mut fail_runner = PropRunner::with_config(fail_cfg, "carbyne-prop", "prop_suite");
    let res = fail_runner.check("expected_fail_probe", 10, 2, |_| Err::<(), i32>(77));
    check(
        res == Err(PropFailure {
            seed: 0x1111,
            case: 5,
        }),
        65,
    )?;

    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    if let Err(code) = test_rng_determinism_and_ranges() {
        return carbyne_prop::fail_status("prop_suite", code);
    }
    if let Err(code) = test_config_parsing() {
        return carbyne_prop::fail_status("prop_suite", code);
    }
    if let Err(code) = test_value_shrinking() {
        return carbyne_prop::fail_status("prop_suite", code);
    }
    if let Err(code) = test_seq_shrinking() {
        return carbyne_prop::fail_status("prop_suite", code);
    }
    if let Err(code) = test_runner_and_replay(args) {
        return carbyne_prop::fail_status("prop_suite", code);
    }
    0
}
