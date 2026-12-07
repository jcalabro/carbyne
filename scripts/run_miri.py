#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from _lib import (
    ScriptError,
    cpu_workers,
    parse_cargo_binaries,
    require_binary,
    require_tool,
    run_cmd,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

STACKED_SUITES: Final[tuple[str, ...]] = (
    "minimal_entry",
    "startup_and_mem",
    "cpu_and_invariant_suite",
    "alloc_suite",
    "math_suite",
    "collections_ext_suite",
    "collections_suite",
    "hash_suite",
    "text_suite",
    "encoding_suite",
    "compress_suite",
    "crypto_suite",
    "ops_suite",
    "debug_suite",
    "cli_suite",
    "net_suite",
    "dns_suite",
    "tls_suite",
    "http_suite",
    "determinism_suite",
    "domain_suite",
    "io_suite",
    "rt_executor_suite",
    "sim_suite",
    "sim_nemesis_gauntlet",
    "uring_torture_suite",
    "rt_conformance_suite",
    "smp_suite",
    "process_signal_cli_suite",
    "e2e_flagship_suite",
)

# Suites whose crates contain `unsafe` (or directly drive unsafe runtime/executor/SIMD internals).
# Ordered longest-Tree-Borrows-first (LPT) so the parallel worker pool finishes with minimal tail.
UNSAFE_DUAL_MODEL_SUITES_LPT: Final[tuple[str, ...]] = (
    "crypto_suite",
    "rt_executor_suite",
    "rt_conformance_suite",
    "smp_suite",
    "collections_ext_suite",
    "collections_suite",
    "sim_suite",
    "e2e_flagship_suite",
    "sim_nemesis_gauntlet",
    "process_signal_cli_suite",
    "domain_suite",
    "io_suite",
    "text_suite",
    "startup_and_mem",
    "hash_suite",
    "alloc_suite",
    "uring_torture_suite",
    "cpu_and_invariant_suite",
)

# Leaf crates that are 100% `#![forbid(unsafe_code)]`: verified under strict-provenance Stacked
# Borrows by default (strictly tighter than Tree Borrows for safe-Rust callers of lower unsafe
# crates). Pass `--all-tb` to also run Tree Borrows on these pure-safe suites.
PURE_SAFE_SUITES_LPT: Final[tuple[str, ...]] = (
    "compress_suite",
    "debug_suite",
    "http_suite",
    "math_suite",
    "encoding_suite",
    "ops_suite",
    "determinism_suite",
    "cli_suite",
    "net_suite",
    "dns_suite",
    "tls_suite",
)

SB_FLAGS: Final[str] = "-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check"
TB_FLAGS: Final[str] = f"{SB_FLAGS} -Zmiri-tree-borrows"
UNSET_ENV: Final[tuple[str, ...]] = ("RUST_SRC_PATH",)


@dataclass(frozen=True, slots=True)
class MiriJob:
    label: str
    miri_flags: str
    launcher: Path
    extra_args: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MiriResult:
    job: MiriJob
    ok: bool
    elapsed_ms: int
    output: str


def _base_miri_env() -> dict[str, str]:
    return {
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "cc",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER": "cc",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "",
        "CARGO_INCREMENTAL": "0",
    }


def _run_miri_job(
    cargo_miri: str,
    base_env: Mapping[str, str],
    job: MiriJob,
) -> MiriResult:
    job_env = dict(base_env)
    job_env["MIRIFLAGS"] = job.miri_flags

    t0 = time.perf_counter_ns()
    proc = run_cmd(
        [cargo_miri, "runner", str(job.launcher), *job.extra_args],
        env=job_env,
        unset_env=UNSET_ENV,
        check_rc=False,
    )
    elapsed_ms = round((time.perf_counter_ns() - t0) / 1_000_000)
    combined = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
    return MiriResult(
        job=job,
        ok=proc.returncode == 0,
        elapsed_ms=elapsed_ms,
        output=combined,
    )


def _parse_shard(spec: str) -> tuple[int, int]:
    head, sep, tail = spec.partition("/")
    if not sep or "/" in tail:
        raise ScriptError(f"--shard expects I/N (e.g. 1/3), got: {spec!r}")
    try:
        index = int(head)
        total = int(tail)
    except ValueError as err:
        raise ScriptError(f"--shard expects integer I/N, got: {spec!r}") from err
    if total < 1 or not (1 <= index <= total):
        raise ScriptError(f"--shard index must satisfy 1 <= I <= N, got: {spec!r}")
    return (index, total)


def _parse_args(
    argv: list[str],
) -> tuple[tuple[str, ...], bool, bool, bool, tuple[int, int] | None]:
    packages: list[str] = []
    sb_only = False
    tb_only = False
    all_tb = False
    shard: tuple[int, int] | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--package":
            if i + 1 >= len(argv):
                raise ScriptError("--package requires a crate name")
            packages.append(argv[i + 1])
            i += 2
        elif arg == "--shard":
            if i + 1 >= len(argv):
                raise ScriptError("--shard requires I/N (e.g. 1/3)")
            shard = _parse_shard(argv[i + 1])
            i += 2
        elif arg == "--sb-only":
            sb_only = True
            i += 1
        elif arg == "--tb-only":
            tb_only = True
            i += 1
        elif arg == "--all-tb":
            all_tb = True
            i += 1
        else:
            raise ScriptError(f"unsupported arguments to run_miri.py: {' '.join(argv)}")
    if sb_only and tb_only:
        raise ScriptError("--sb-only and --tb-only are mutually exclusive")
    return (tuple(packages), sb_only, tb_only, all_tb, shard)


# Heavy Tree Borrows jobs in measured longest-first order (LPT) so both local workers
# and snake-ordered CI shards balance evenly with minimal tail latency.
TB_HEAVY_ORDER: Final[tuple[tuple[str, tuple[str, ...], str | None], ...]] = (
    ("rt_executor_suite", ("--miri-part=4",), "[part 4/4]"),
    ("rt_conformance_suite", (), None),
    ("crypto_suite", (), None),
    ("smp_suite", ("--miri-weak-mem",), "[weak-mem 4 seeds]"),
    ("collections_suite", (), None),
    ("smp_suite", ("--miri-part=2",), "[part 2/2]"),
    ("e2e_flagship_suite", (), None),
    ("rt_executor_suite", ("--miri-part=1",), "[part 1/4]"),
    ("sim_suite", (), None),
    ("rt_executor_suite", ("--miri-part=2",), "[part 2/4]"),
    ("collections_ext_suite", (), None),
    ("smp_suite", ("--miri-part=1",), "[part 1/2]"),
    ("sim_nemesis_gauntlet", (), None),
    ("domain_suite", (), None),
    ("rt_executor_suite", ("--miri-part=3",), "[part 3/4]"),
    ("process_signal_cli_suite", (), None),
    ("io_suite", (), None),
    ("text_suite", (), None),
    ("alloc_suite", (), None),
    ("startup_and_mem", (), None),
    ("hash_suite", (), None),
    ("uring_torture_suite", (), None),
    ("cpu_and_invariant_suite", (), None),
)


def _tb_jobs(launchers: Mapping[str, Path], *, all_tb: bool) -> list[MiriJob]:
    jobs: list[MiriJob] = []
    for suite, extra_args, suffix in TB_HEAVY_ORDER:
        launcher = launchers.get(suite)
        if launcher is None:
            continue
        is_weak = extra_args == ("--miri-weak-mem",)
        flags = f"{TB_FLAGS} -Zmiri-many-seeds=0..4" if is_weak else TB_FLAGS
        label = f"tree-borrows    :: {suite}" + (f" {suffix}" if suffix is not None else "")
        jobs.append(
            MiriJob(label=label, miri_flags=flags, launcher=launcher, extra_args=extra_args)
        )
    if all_tb:
        jobs.extend(_suite_jobs(launchers, PURE_SAFE_SUITES_LPT, "tree-borrows   ", TB_FLAGS))
    return jobs


def _suite_jobs(
    launchers: Mapping[str, Path],
    suites: tuple[str, ...],
    model_label: str,
    miri_flags: str,
) -> list[MiriJob]:
    return [
        MiriJob(label=f"{model_label} :: {suite}", miri_flags=miri_flags, launcher=launchers[suite])
        for suite in suites
        if suite in launchers
    ]


def _select_shard(jobs: list[MiriJob], shard: tuple[int, int]) -> list[MiriJob]:
    """Partition LPT-ordered jobs across N shards using snake ordering for balanced load."""
    index, total = shard
    target = index - 1
    selected: list[MiriJob] = []
    for pos, job in enumerate(jobs):
        block, offset = divmod(pos, total)
        bucket = offset if block % 2 == 0 else (total - 1 - offset)
        if bucket == target:
            selected.append(job)
    return selected


def _build_jobs(
    launchers: Mapping[str, Path],
    *,
    sb_only: bool,
    tb_only: bool,
    all_tb: bool,
) -> list[MiriJob]:
    # Submit longest Tree Borrows jobs first (LPT) so workers and CI shards finish evenly.
    jobs: list[MiriJob] = []
    if not sb_only:
        jobs.extend(_tb_jobs(launchers, all_tb=all_tb))
    if not tb_only:
        all_sb_suites = (*UNSAFE_DUAL_MODEL_SUITES_LPT, *PURE_SAFE_SUITES_LPT)
        jobs.extend(_suite_jobs(launchers, all_sb_suites, "stacked-borrows", SB_FLAGS))
        if "smp_suite" in launchers:
            jobs.append(
                MiriJob(
                    label="stacked-borrows :: smp_suite [weak-mem 4 seeds]",
                    miri_flags=f"{SB_FLAGS} -Zmiri-many-seeds=0..4",
                    launcher=launchers["smp_suite"],
                    extra_args=("--miri-weak-mem",),
                )
            )
        if "minimal_entry" in launchers:
            jobs.append(
                MiriJob(
                    label="stacked-borrows :: minimal_entry",
                    miri_flags=SB_FLAGS,
                    launcher=launchers["minimal_entry"],
                )
            )
    return jobs


def _mode_label(*, sb_only: bool, tb_only: bool) -> str:
    if sb_only:
        return "Stacked Borrows"
    if tb_only:
        return "Tree Borrows"
    return "Stacked & Tree Borrows"


def _execute_jobs(
    cargo_miri: str,
    env: Mapping[str, str],
    jobs: list[MiriJob],
) -> tuple[int, bool]:
    failed = False
    completed = 0
    with ThreadPoolExecutor(max_workers=cpu_workers()) as pool:
        futures = [pool.submit(_run_miri_job, cargo_miri, env, job) for job in jobs]
        for future in as_completed(futures):
            res = future.result()
            completed += 1
            if res.ok:
                print(f"  [MIRI PASS {res.elapsed_ms:6d} ms] {res.job.label}", flush=True)
            else:
                failed = True
                print(f"  [MIRI FAIL] {res.job.label}", file=sys.stderr, flush=True)
                if res.output:
                    print(res.output, file=sys.stderr, flush=True)
    return (completed, failed)


def main() -> int:
    cargo = require_tool("cargo")
    miri = require_tool("miri")
    cargo_miri = require_tool("cargo-miri")
    packages, sb_only, tb_only, all_tb, shard = _parse_args(sys.argv[1:])

    env = _base_miri_env()
    sysroot = run_cmd(
        [cargo, "miri", "setup", "--print-sysroot"],
        env=env,
        unset_env=UNSET_ENV,
    ).stdout.strip()
    if not sysroot:
        raise ScriptError("`cargo miri setup --print-sysroot` returned an empty path")

    env["MIRI_SYSROOT"] = sysroot
    env["RUSTC"] = miri

    build_env = dict(env)
    build_env["MIRIFLAGS"] = SB_FLAGS

    build_cmd = [cargo, "miri", "test", "--no-run", "--message-format=json"]
    if packages:
        for pkg in packages:
            build_cmd.extend(["-p", pkg])
        build_cmd.append("--tests")
    else:
        build_cmd.extend(["--workspace", "--tests"])

    build_out = run_cmd(build_cmd, env=build_env, unset_env=UNSET_ENV).stdout
    binaries = parse_cargo_binaries(build_out)
    selected_suites = (
        tuple(s for s in STACKED_SUITES if s in binaries) if packages else STACKED_SUITES
    )
    if not selected_suites:
        print(f"miri ok (0 miri suites in packages {', '.join(packages)})")
        return 0

    launchers = {
        suite: require_binary(binaries, suite, context="miri --no-run", require_executable=False)
        for suite in selected_suites
    }
    jobs = _build_jobs(launchers, sb_only=sb_only, tb_only=tb_only, all_tb=all_tb)
    if shard is not None:
        jobs = _select_shard(jobs, shard)

    completed, failed = _execute_jobs(cargo_miri, env, jobs)
    if failed:
        return 1

    mode = _mode_label(sb_only=sb_only, tb_only=tb_only)
    shard_suffix = f" [shard {shard[0]}/{shard[1]}]" if shard is not None else ""
    print(f"miri ok ({completed} strict-provenance {mode} runs passed{shard_suffix})", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        raise SystemExit(1) from None
