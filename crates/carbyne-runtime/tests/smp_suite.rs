//! Portable exhaustive formal Dekker `SeqCst` sleep/wake DFS proofs.

#![no_std]
#![no_main]

use carbyne_sys::ProcessArgs;

#[cfg(not(miri))]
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

fn main(_args: ProcessArgs) -> i32 {
    #[cfg(not(miri))]
    verify_formal_dekker_exhaustively();

    let _ = carbyne_sys::write_stdout_all(b"smp_suite ok\n");
    0
}

carbyne_sys::entry!(main);
