#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send, clippy::similar_names)]

//! Portable 76-Scenario Async Conformance Suite (`SimEngine` golden & hostile TCP split parity).

#[path = "rt_conformance_common.rs"]
#[allow(dead_code)]
mod common;

use carbyne_sys::{ProcessArgs, write_stdout_all};

fn main(args: ProcessArgs) -> i32 {
    let mut miri_part: u8 = 0;
    for arg in args.args().skip(1) {
        if arg == b"--miri-part=1" {
            miri_part = 1;
        } else if arg == b"--miri-part=2" {
            miri_part = 2;
        } else if arg == b"--miri-part=3" {
            miri_part = 3;
        } else if arg == b"--miri-part=4" {
            miri_part = 4;
        } else if arg == b"--miri-part=5" {
            miri_part = 5;
        } else if arg == b"--miri-part=6" {
            miri_part = 6;
        } else if arg == b"--miri-part=7" {
            miri_part = 7;
        }
    }

    let golden_sim = common::run_sim_conformance(args, false, miri_part);
    common::verify_expected_golden(&golden_sim, miri_part);

    #[cfg(not(miri))]
    if miri_part == 0 {
        let split_sim = common::run_sim_conformance(args, true, 0);
        common::assert_parity(&golden_sim, &split_sim, b"SimEngine(tcp_split+short_io)");
    }

    if write_stdout_all(b"rt_conformance_suite ok (76/76 scenarios)\n").is_err() {
        return 1;
    }

    0
}

carbyne_sys::entry!(main);
