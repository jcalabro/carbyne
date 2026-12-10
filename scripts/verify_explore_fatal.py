#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Checks the concurrency explorer's fatal paths.

A deadlock, a livelock or a misuse of the explorer ends the process, so each case runs
`explore_model_suite --fatal=NAME` as a child and checks its exit status and report.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Final

from _lib import ScriptError, parse_cargo_binaries, require_binary, require_tool, run_cmd

FATAL_EXIT: Final[int] = 101
TIMEOUT_SEC: Final[float] = 60.0


@dataclass(frozen=True, slots=True)
class FatalCase:
    name: str
    expected: tuple[str, ...]


CASES: Final[tuple[FatalCase, ...]] = (
    FatalCase("deadlock", ("deadlock, nothing can wake: `t0` `t1`", "wait", "blocks")),
    FatalCase(
        "lost-wakeup",
        ("deadlock, nothing can wake: `t0`", "woke 0", "CARBYNE_EXPLORE_REPLAY=0,1,1"),
    ),
    FatalCase("livelock", ("step limit reached", "spin_loop")),
    FatalCase("branches", ("more choice points than max_branches",)),
    FatalCase("nondeterminism", ("the scenario is not deterministic",)),
    FatalCase("bad-replay", ("the replay names a thread that cannot run",)),
)


def main() -> int:
    args = sys.argv[1:]
    if len(args) != 1:
        raise ScriptError("usage: verify_explore_fatal.py <target-triple>")

    target = args[0]
    cargo = require_tool("cargo")
    build = run_cmd(
        [
            cargo,
            "test",
            "--profile",
            "fast-opt",
            "-p",
            "carbyne-sim",
            "--features",
            "explore",
            "--test",
            "explore_model_suite",
            "--target",
            target,
            "--no-run",
            "--message-format=json",
        ]
    )
    binary = require_binary(
        parse_cargo_binaries(build.stdout, target_triple=target),
        "explore_model_suite",
        context=target,
    )

    for case in CASES:
        proc = run_cmd(
            [str(binary), f"--fatal={case.name}"],
            timeout_sec=TIMEOUT_SEC,
            check_rc=False,
        )
        if proc.returncode != FATAL_EXIT:
            raise ScriptError(
                f"--fatal={case.name}: exit {proc.returncode}, expected {FATAL_EXIT}\n"
                f"{proc.stdout}{proc.stderr}"
            )

        for text in case.expected:
            if text not in proc.stderr:
                raise ScriptError(
                    f"--fatal={case.name}: report lacks {text!r}\n{proc.stderr[:4000]}"
                )

    print(f"verify-explore-fatal ok ({len(CASES)} fatal paths reported and exited {FATAL_EXIT})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        raise SystemExit(1) from None
