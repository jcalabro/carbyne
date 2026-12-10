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
    "prop_suite",
    "startup_and_mem",
    "cpu_and_invariant_suite",
    "alloc_suite",
    "ledger_suite",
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
    "storage_suite",
    "determinism_suite",
    "domain_suite",
    "io_suite",
    "rt_executor_suite",
    "sim_suite",
    "sim_nemesis_gauntlet",
    "uring_torture_suite",
    "rt_conformance_suite",
    "smp_suite",
    "smp_linux_suite",
    "process_signal_cli_suite",
    "e2e_flagship_suite",
    "storage_dst_suite",
    "golden_digests",
    "explore_model_suite",
)

# Built only with `--features explore`, so a run without the feature leaves them out.
FEATURE_GATED_SUITES: Final[frozenset[str]] = frozenset({"explore_model_suite"})

MIRI_TARGET: Final[str] = "x86_64-unknown-linux-gnu"
SB_FLAGS: Final[str] = "-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check"
TB_FLAGS: Final[str] = f"{SB_FLAGS} -Zmiri-tree-borrows"
UNSET_ENV: Final[tuple[str, ...]] = ("RUST_SRC_PATH",)


@dataclass(frozen=True, slots=True)
class JobSpec:
    suite: str
    est_tb_s: int
    est_sb_s: int
    extra_args: tuple[str, ...] = ()
    suffix: str | None = None
    extra_miri_flags: str = ""


@dataclass(frozen=True, slots=True)
class MiriJob:
    label: str
    miri_flags: str
    launcher: Path
    est_s: int
    extra_args: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MiriResult:
    job: MiriJob
    ok: bool
    elapsed_ms: int
    output: str


# Suites whose crates contain `unsafe` (or directly test `unsafe` runtime/executor/SIMD internals).
# Every spec here runs under BOTH Tree Borrows and Stacked Borrows.
UNSAFE_DUAL_SPECS: Final[tuple[JobSpec, ...]] = (
    JobSpec("rt_conformance_suite", 96, 10, ("--miri-part=1",), "[part 1/7]"),
    JobSpec("rt_conformance_suite", 112, 12, ("--miri-part=2",), "[part 2/7]"),
    JobSpec("rt_conformance_suite", 45, 8, ("--miri-part=3",), "[part 3/7]"),
    JobSpec("rt_conformance_suite", 28, 5, ("--miri-part=4",), "[part 4/7]"),
    JobSpec("rt_conformance_suite", 34, 5, ("--miri-part=5",), "[part 5/7]"),
    JobSpec("rt_conformance_suite", 42, 8, ("--miri-part=6",), "[part 6/7]"),
    JobSpec("rt_conformance_suite", 88, 9, ("--miri-part=7",), "[part 7/7]"),
    JobSpec("crypto_suite", 13, 9, ("--miri-part=1",), "[part 1/11]"),
    JobSpec("crypto_suite", 38, 17, ("--miri-part=2",), "[part 2/11]"),
    JobSpec("crypto_suite", 26, 12, ("--miri-part=3",), "[part 3/11]"),
    JobSpec("crypto_suite", 32, 16, ("--miri-part=4",), "[part 4/11]"),
    JobSpec("rt_executor_suite", 10, 3, ("--miri-part=1",), "[part 1/8]"),
    JobSpec("rt_executor_suite", 6, 2, ("--miri-part=2",), "[part 2/8]"),
    JobSpec("rt_executor_suite", 25, 4, ("--miri-part=3",), "[part 3/8]"),
    JobSpec("rt_executor_suite", 18, 3, ("--miri-part=4",), "[part 4/8]"),
    JobSpec("rt_executor_suite", 9, 2, ("--miri-part=5",), "[part 5/8]"),
    JobSpec("rt_executor_suite", 44, 4, ("--miri-part=6",), "[part 6/8]"),
    JobSpec("rt_executor_suite", 72, 14, ("--miri-part=7",), "[part 7/8]"),
    JobSpec("rt_executor_suite", 58, 6, ("--miri-part=8",), "[part 8/8]"),
    JobSpec("explore_model_suite", 30, 20),
    JobSpec("smp_linux_suite", 1, 1, ("--miri-part=1",), "[part 1/3]"),
    JobSpec("smp_linux_suite", 74, 35, ("--miri-part=2",), "[part 2/3]"),
    JobSpec("smp_linux_suite", 60, 5, ("--miri-part=3",), "[part 3/3]"),
    JobSpec(
        "smp_linux_suite",
        10,
        3,
        ("--miri-weak-mem",),
        "[weak-mem seeds 0..2]",
        "-Zmiri-many-seeds=0..2",
    ),
    JobSpec(
        "smp_linux_suite",
        9,
        3,
        ("--miri-weak-mem",),
        "[weak-mem seeds 2..4]",
        "-Zmiri-many-seeds=2..4",
    ),
    JobSpec("collections_suite", 2, 2, ("--miri-part=1",), "[part 1/4]"),
    JobSpec("collections_suite", 12, 8, ("--miri-part=2",), "[part 2/4]"),
    JobSpec("collections_suite", 2, 1, ("--miri-part=4",), "[part 4/4]"),
    JobSpec("io_suite", 52, 15),
    JobSpec("domain_suite", 41, 12),
    JobSpec("text_suite", 28, 10),
    JobSpec("uring_torture_suite", 17, 9),
    JobSpec("alloc_suite", 26, 5),
    JobSpec("ledger_suite", 10, 5),
    JobSpec("startup_and_mem", 25, 11),
    JobSpec("hash_suite", 20, 8),
    JobSpec("cpu_and_invariant_suite", 1, 1),
)

# Pure-safe (`#![forbid(unsafe_code)]`) suites and sub-suites: verified under strict-provenance
# Stacked Borrows by default (strictly tighter than Tree Borrows for safe-Rust callers of lower
# unsafe crates). Pass `--all-tb` to also run Tree Borrows on these pure-safe suites.
PURE_SAFE_SPECS: Final[tuple[JobSpec, ...]] = (
    JobSpec("crypto_suite", 85, 78, ("--miri-part=5",), "[part 5/11]"),
    JobSpec("crypto_suite", 24, 19, ("--miri-part=6",), "[part 6/11]"),
    JobSpec("crypto_suite", 24, 20, ("--miri-part=7",), "[part 7/11]"),
    JobSpec("crypto_suite", 60, 50, ("--miri-part=8",), "[part 8/11]"),
    JobSpec("crypto_suite", 36, 31, ("--miri-part=9",), "[part 9/11]"),
    JobSpec("crypto_suite", 60, 52, ("--miri-part=10",), "[part 10/11]"),
    JobSpec("crypto_suite", 22, 18, ("--miri-part=11",), "[part 11/11]"),
    JobSpec("collections_suite", 10, 5, ("--miri-part=3",), "[part 3/4]"),
    JobSpec("compress_suite", 38, 31, ("--miri-part=1",), "[part 1/2]"),
    JobSpec("compress_suite", 45, 39, ("--miri-part=2",), "[part 2/2]"),
    JobSpec("tls_suite", 18, 15, ("--miri-part=1",), "[part 1/16]"),
    JobSpec("tls_suite", 48, 40, ("--miri-part=2",), "[part 2/16]"),
    JobSpec("tls_suite", 54, 45, ("--miri-part=3",), "[part 3/16]"),
    JobSpec("tls_suite", 82, 70, ("--miri-part=4",), "[part 4/16]"),
    JobSpec("tls_suite", 66, 56, ("--miri-part=5",), "[part 5/16]"),
    JobSpec("tls_suite", 84, 74, ("--miri-part=6",), "[part 6/16]"),
    JobSpec("tls_suite", 86, 76, ("--miri-part=7",), "[part 7/16]"),
    JobSpec("tls_suite", 58, 48, ("--miri-part=8",), "[part 8/16]"),
    JobSpec("tls_suite", 32, 27, ("--miri-part=9",), "[part 9/16]"),
    JobSpec("tls_suite", 27, 23, ("--miri-part=10",), "[part 10/16]"),
    JobSpec("tls_suite", 74, 63, ("--miri-part=11",), "[part 11/16]"),
    JobSpec("tls_suite", 78, 66, ("--miri-part=12",), "[part 12/16]"),
    JobSpec("tls_suite", 76, 65, ("--miri-part=13",), "[part 13/16]"),
    JobSpec("tls_suite", 88, 77, ("--miri-part=14",), "[part 14/16]"),
    JobSpec("tls_suite", 92, 81, ("--miri-part=15",), "[part 15/16]"),
    JobSpec("tls_suite", 60, 50, ("--miri-part=16",), "[part 16/16]"),
    JobSpec("e2e_flagship_suite", 90, 19),
    JobSpec("http_suite", 35, 30),
    JobSpec("net_suite", 25, 17),
    JobSpec("collections_ext_suite", 80, 26),
    JobSpec("encoding_suite", 28, 27),
    JobSpec("determinism_suite", 14, 8),
    JobSpec("sim_nemesis_gauntlet", 50, 9),
    JobSpec("process_signal_cli_suite", 22, 9),
    JobSpec("sim_suite", 35, 11),
    JobSpec("math_suite", 12, 9),
    JobSpec("debug_suite", 10, 7),
    JobSpec("cli_suite", 4, 3),
    JobSpec("ops_suite", 2, 2),
    JobSpec("dns_suite", 2, 1),
    JobSpec("storage_suite", 5, 3),
    JobSpec("storage_dst_suite", 18, 8),
    JobSpec("smp_suite", 1, 1),
    JobSpec("golden_digests", 20, 14, ("--miri-part=1",), "[part 1/5]"),
    JobSpec("golden_digests", 40, 29, ("--miri-part=2",), "[part 2/5]"),
    JobSpec("golden_digests", 10, 6, ("--miri-part=3",), "[part 3/5]"),
    JobSpec("golden_digests", 110, 85, ("--miri-part=4",), "[part 4/5]"),
    JobSpec("golden_digests", 130, 110, ("--miri-part=5",), "[part 5/5]"),
)

SB_ONLY_SPECS: Final[tuple[JobSpec, ...]] = (
    JobSpec("minimal_entry", 1, 1),
    JobSpec("prop_suite", 1, 1),
)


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


def _flag_value(argv: list[str], i: int, hint: str) -> str:
    if i + 1 >= len(argv):
        raise ScriptError(hint)

    return argv[i + 1]


def _parse_args(
    argv: list[str],
) -> tuple[
    tuple[str, ...], tuple[str, ...], tuple[str, ...], bool, bool, bool, tuple[int, int] | None
]:
    packages: list[str] = []
    features: list[str] = []
    suites: list[str] = []
    sb_only = False
    tb_only = False
    all_tb = False
    shard: tuple[int, int] | None = None
    i = 0

    while i < len(argv):
        arg = argv[i]
        if arg == "--package":
            packages.append(_flag_value(argv, i, "--package requires a crate name"))
            i += 2
        elif arg == "--features":
            features.append(_flag_value(argv, i, "--features requires a feature list"))
            i += 2
        elif arg == "--suite":
            suites.append(_flag_value(argv, i, "--suite requires a suite name"))
            i += 2
        elif arg == "--shard":
            shard = _parse_shard(_flag_value(argv, i, "--shard requires I/N (e.g. 1/3)"))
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

    return (tuple(packages), tuple(features), tuple(suites), sb_only, tb_only, all_tb, shard)


def _expand_specs(
    launchers: Mapping[str, Path],
    specs: tuple[JobSpec, ...],
    model_label: str,
    base_flags: str,
    *,
    is_tb: bool,
) -> list[MiriJob]:
    jobs: list[MiriJob] = []
    for spec in specs:
        launcher = launchers.get(spec.suite)
        if launcher is None:
            continue

        flags = f"{base_flags} {spec.extra_miri_flags}".strip()
        suffix = f" {spec.suffix}" if spec.suffix is not None else ""
        jobs.append(
            MiriJob(
                label=f"{model_label} :: {spec.suite}{suffix}",
                miri_flags=flags,
                launcher=launcher,
                est_s=spec.est_tb_s if is_tb else spec.est_sb_s,
                extra_args=spec.extra_args,
            )
        )

    return jobs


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
    jobs: list[MiriJob] = []
    if not sb_only:
        jobs.extend(
            _expand_specs(launchers, UNSAFE_DUAL_SPECS, "tree-borrows   ", TB_FLAGS, is_tb=True)
        )

        if all_tb:
            jobs.extend(
                _expand_specs(launchers, PURE_SAFE_SPECS, "tree-borrows   ", TB_FLAGS, is_tb=True)
            )

    if not tb_only:
        jobs.extend(
            _expand_specs(launchers, PURE_SAFE_SPECS, "stacked-borrows", SB_FLAGS, is_tb=False)
        )

        jobs.extend(
            _expand_specs(launchers, UNSAFE_DUAL_SPECS, "stacked-borrows", SB_FLAGS, is_tb=False)
        )

        jobs.extend(
            _expand_specs(launchers, SB_ONLY_SPECS, "stacked-borrows", SB_FLAGS, is_tb=False)
        )

    # Sort globally longest-first (LPT) across both models so heavy SB and TB jobs launch at t=0.
    jobs.sort(key=lambda j: (-j.est_s, j.label))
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
    t_wall = time.perf_counter_ns()
    cargo = require_tool("cargo")
    miri = require_tool("miri")
    cargo_miri = require_tool("cargo-miri")
    packages, features, suites, sb_only, tb_only, all_tb, shard = _parse_args(sys.argv[1:])

    env = _base_miri_env()
    sysroot = run_cmd(
        [cargo, "miri", "setup", "--target", MIRI_TARGET, "--print-sysroot"],
        env=env,
        unset_env=UNSET_ENV,
    ).stdout.strip()

    if not sysroot:
        raise ScriptError("`cargo miri setup --print-sysroot` returned an empty path")

    env["MIRI_SYSROOT"] = sysroot
    env["RUSTC"] = miri

    build_env = dict(env)
    build_env["MIRIFLAGS"] = SB_FLAGS

    build_cmd = [
        cargo,
        "miri",
        "test",
        "--target",
        MIRI_TARGET,
        "--no-run",
        "--message-format=json",
    ]
    if packages:
        for pkg in packages:
            build_cmd.extend(["-p", pkg])

        build_cmd.append("--tests")
    else:
        build_cmd.extend(["--workspace", "--tests"])

    for feature in features:
        build_cmd.extend(["--features", feature])

    build_out = run_cmd(build_cmd, env=build_env, unset_env=UNSET_ENV).stdout
    binaries = parse_cargo_binaries(build_out, target_triple=MIRI_TARGET)
    selected_suites = tuple(
        s
        for s in STACKED_SUITES
        if (s in binaries if packages or s in FEATURE_GATED_SUITES else True)
        and (not suites or s in suites)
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

    wall_s = (time.perf_counter_ns() - t_wall) / 1_000_000_000
    mode = _mode_label(sb_only=sb_only, tb_only=tb_only)
    shard_suffix = f" [shard {shard[0]}/{shard[1]}]" if shard is not None else ""
    msg = (
        f"miri ok ({completed} strict-provenance {mode} runs passed{shard_suffix} in {wall_s:.1f}s)"
    )

    print(msg, flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        raise SystemExit(1) from None
