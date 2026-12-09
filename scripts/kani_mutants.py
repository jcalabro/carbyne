#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///

# Measures how much the Kani proofs actually catch. Takes a random sample of cargo-mutants
# mutations to each file that has proofs, applies them one at a time to a private copy of the
# repo, and runs that file's proofs. A proof run that still passes means the mutant survived.
#
# This is slow: a 120-mutant run takes 20 to 35 minutes with every core busy.
from __future__ import annotations

import argparse
import json
import os
import queue
import random
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from _lib import REPO_ROOT, ScriptError, require_tool, run_cmd

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class Target:
    crate: str
    path: str
    # Passed to `cargo kani --harness`: every proof whose name contains it runs.
    harness_filter: str


TARGETS: Final[tuple[Target, ...]] = (
    Target("carbyne-alloc", "crates/carbyne-alloc/src/pool.rs", "pool_"),
    Target("carbyne-collections", "crates/carbyne-collections/src/ring_buf.rs", "ring_buf"),
    Target("carbyne-collections", "crates/carbyne-collections/src/slot_map.rs", "slot_map"),
    Target("carbyne-collections", "crates/carbyne-collections/src/fixed_table.rs", "fixed_table"),
    Target("carbyne-io", "crates/carbyne-io/src/buf.rs", "io_"),
)

WORK_DIR: Final[Path] = REPO_ROOT / "target" / "kani-mutants"
COPY_IGNORE: Final = shutil.ignore_patterns("target", ".git", ".direnv")
RUN_TIMEOUT_SEC: Final[float] = 600.0


@dataclass(frozen=True)
class Mutant:
    target: Target
    name: str
    line: int
    start: tuple[int, int]
    end: tuple[int, int]
    replacement: str


@dataclass(frozen=True)
class Outcome:
    mutant: Mutant
    status: str
    detail: str
    secs: int


def list_mutants(target: Target) -> list[Mutant]:
    proc = run_cmd(["cargo", "mutants", "-p", target.crate, "--list", "--json", "-f", target.path])
    return [
        Mutant(
            target=target,
            name=raw["name"],
            line=raw["span"]["start"]["line"],
            start=(raw["span"]["start"]["line"], raw["span"]["start"]["column"]),
            end=(raw["span"]["end"]["line"], raw["span"]["end"]["column"]),
            replacement=raw["replacement"],
        )
        for raw in json.loads(proc.stdout)
    ]


# cargo-mutants spans are 1-based (line, column), with the end column exclusive.
def apply_mutant(source: str, mutant: Mutant) -> str:
    lines = source.splitlines(keepends=True)

    def offset(pos: tuple[int, int]) -> int:
        return sum(len(line) for line in lines[: pos[0] - 1]) + pos[1] - 1

    return source[: offset(mutant.start)] + mutant.replacement + source[offset(mutant.end) :]


def classify(returncode: int, output: str) -> tuple[str, str]:
    if returncode == 0:
        return "survived", ""
    if "could not compile" in output or "compilation errors" in output:
        return "unviable", ""
    failed = [line for line in output.splitlines() if line.startswith("Failed Checks:")]
    if failed:
        return "caught", failed[0].removeprefix("Failed Checks:").strip()
    if "timed out" in output:
        return "timeout", ""
    return "caught", output[-200:].strip()


def run_mutant(mutant: Mutant, copy: Path, kani_flags: list[str]) -> Outcome:
    pristine = (REPO_ROOT / mutant.target.path).read_text(encoding="utf-8")
    mutated_file = copy / mutant.target.path
    mutated_file.write_text(apply_mutant(pristine, mutant), encoding="utf-8")

    # Mutants often leave code unused. Capping lints keeps those compiling, as `just mutants` does.
    env = os.environ | {"RUSTC_WRAPPER": str(REPO_ROOT / "scripts" / "rustc_cap_lints.sh")}
    cmd = ["cargo", "kani", "-p", mutant.target.crate, "--harness", mutant.target.harness_filter]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [*cmd, *kani_flags],
            cwd=copy,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=RUN_TIMEOUT_SEC,
            check=False,
        )
        status, detail = classify(proc.returncode, proc.stdout + proc.stderr)
    except subprocess.TimeoutExpired:
        status, detail = "timeout", ""
    finally:
        mutated_file.write_text(pristine, encoding="utf-8")

    return Outcome(mutant, status, detail, round(time.monotonic() - start))


def worker(
    index: int,
    jobs: queue.Queue[Mutant],
    kani_flags: list[str],
    outcomes: list[Outcome],
    lock: threading.Lock,
) -> None:
    copy = WORK_DIR / f"worker-{index}"
    shutil.copytree(REPO_ROOT, copy, ignore=COPY_IGNORE)
    while True:
        try:
            mutant = jobs.get_nowait()
        except queue.Empty:
            return

        outcome = run_mutant(mutant, copy, kani_flags)
        with lock:
            outcomes.append(outcome)
            print(
                f"[{len(outcomes)}] {outcome.status:8} {outcome.secs:4}s  {mutant.name}",
                flush=True,
            )


def report(outcomes: list[Outcome]) -> None:
    print()
    total: Counter[str] = Counter()
    for target in TARGETS:
        counts = Counter(o.status for o in outcomes if o.mutant.target == target)
        total.update(counts)
        print(f"{target.path}: {dict(sorted(counts.items()))}")

    viable = total["caught"] + total["survived"] + total["timeout"]
    rate = 100 * total["caught"] // viable if viable else 0
    print(f"\ncaught {total['caught']} of {viable} mutants that compiled ({rate}%)")

    survivors = sorted(o.mutant.name for o in outcomes if o.status == "survived")
    if survivors:
        print("\nsurvived:")
        for name in survivors:
            print(f"  {name}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Mutation-test the Kani proofs (slow).")
    parser.add_argument("--per-file", type=int, default=24, help="mutants sampled per file")
    parser.add_argument("--workers", type=int, default=4, help="mutants checked at once")
    parser.add_argument("--seed", type=int, default=0, help="sample seed")
    parser.add_argument("kani_flags", nargs="*", help="flags passed to `cargo kani`")
    args = parser.parse_args(argv)

    _ = require_tool("cargo-kani")
    _ = require_tool("cargo-mutants")

    # Sampling only picks which mutants to try, so a plain seeded PRNG is what we want.
    rng = random.Random(args.seed)  # noqa: S311
    jobs: queue.Queue[Mutant] = queue.Queue()
    for target in TARGETS:
        mutants = list_mutants(target)
        picked = rng.sample(mutants, min(args.per_file, len(mutants)))
        print(f"{target.path}: {len(mutants)} mutants, checking {len(picked)}", flush=True)
        for mutant in picked:
            jobs.put(mutant)

    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True)

    outcomes: list[Outcome] = []
    lock = threading.Lock()
    threads = [
        threading.Thread(target=worker, args=(i, jobs, args.kani_flags, outcomes, lock))
        for i in range(args.workers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    report(outcomes)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ScriptError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(2) from err
