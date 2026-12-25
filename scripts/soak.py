#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Final

from _lib import (
    REPO_ROOT,
    ScriptError,
    cpu_workers,
    parse_cargo_binaries,
    require_tool,
    run_cmd,
)

PROP_SUITES: Final[tuple[tuple[str, str], ...]] = (
    ("carbyne-prop", "prop_suite"),
    ("carbyne-sys", "startup_and_mem"),
    ("carbyne-sys", "relocation_model"),
    ("carbyne-alloc", "alloc_suite"),
    ("carbyne-collections", "collections_ext_suite"),
    ("carbyne-bytes", "collections_suite"),
    ("carbyne-math", "math_suite"),
    ("carbyne-hash", "hash_suite"),
    ("carbyne-text", "text_suite"),
    ("carbyne-encoding", "encoding_suite"),
    ("carbyne-compress", "compress_suite"),
    ("carbyne-path", "path_suite"),
    ("carbyne-debug", "debug_suite"),
    ("carbyne-net", "net_suite"),
    ("carbyne-dns", "dns_suite"),
    ("carbyne-io", "io_suite"),
    ("carbyne-runtime", "rt_executor_suite"),
)


def parse_duration(raw: str) -> float:
    text = raw.strip().lower()
    if not text:
        raise ScriptError("duration cannot be empty")
    mult = 1.0
    if text.endswith("ms"):
        mult = 0.001
        num = text[:-2]
    elif text.endswith("s"):
        mult = 1.0
        num = text[:-1]
    elif text.endswith("m"):
        mult = 60.0
        num = text[:-1]
    elif text.endswith("h"):
        mult = 3600.0
        num = text[:-1]
    else:
        num = text
    try:
        secs = float(num) * mult
    except ValueError as err:
        raise ScriptError(f"invalid duration: {raw!r} (expected e.g. 30s, 5m, 1h)") from err
    if secs <= 0:
        raise ScriptError(f"duration must be positive: {raw!r}")
    return secs


def build_suites(
    suites: list[tuple[str, str]],
    target: str,
    profile: str,
) -> list[tuple[str, str, str]]:
    cargo = require_tool("cargo")
    pkgs: list[str] = []
    for pkg, _ in suites:
        if pkg not in pkgs:
            pkgs.append(pkg)

    cmd = [
        cargo,
        "test",
        "--profile",
        profile,
        "--target",
        target,
        "--no-run",
        "--message-format=json",
    ]
    for pkg in pkgs:
        cmd.extend(["-p", pkg])
    for _, suite in suites:
        cmd.extend(["--test", suite])

    res = run_cmd(cmd)
    binaries = parse_cargo_binaries(res.stdout, target_triple=target)

    resolved: list[tuple[str, str, str]] = []
    for pkg, suite in suites:
        path = binaries.get(suite)
        if path is None:
            raise ScriptError(f"built binary not found for {pkg}::{suite}")
        resolved.append((pkg, suite, str(path)))
    return resolved


def run_one(
    pkg: str,
    suite: str,
    binary: str,
    seed: int,
    scale: int,
) -> tuple[str, str, int, int, str, str]:
    env = os.environ.copy()
    env["CARBYNE_PROP_SEED"] = f"{seed:#018x}"
    env["CARBYNE_PROP_SCALE"] = str(scale)
    proc = subprocess.run(
        [binary],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return (pkg, suite, seed, proc.returncode, proc.stdout, proc.stderr)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Run carbyne property test suites continuously with fresh seeds."
    )
    parser.add_argument(
        "duration",
        nargs="?",
        default="60s",
        help="How long to soak (e.g. 10s, 60s, 5m, 1h). Default: 60s",
    )
    parser.add_argument(
        "crates",
        nargs="*",
        help="Optional crate or suite names to restrict soaking to.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Cargo target triple (e.g. x86_64-unknown-linux-gnu).",
    )
    parser.add_argument(
        "--profile",
        default="fast-opt",
        help="Cargo profile to build suites with (default: fast-opt).",
    )
    parser.add_argument(
        "--scale",
        type=int,
        default=1,
        help="Case count multiplier passed via CARBYNE_PROP_SCALE (default: 1).",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=0,
        help="Parallel worker count (default: CPU count).",
    )
    args = parser.parse_args(argv)

    duration_s = parse_duration(args.duration)
    if args.crates:
        wanted = set(args.crates)
        selected = [(pkg, suite) for pkg, suite in PROP_SUITES if pkg in wanted or suite in wanted]
        if not selected:
            known = ", ".join(sorted({pkg for pkg, _ in PROP_SUITES}))
            raise ScriptError(f"no property suites matched {args.crates!r}; known crates: {known}")
    else:
        selected = list(PROP_SUITES)

    workers = args.jobs if args.jobs > 0 else min(cpu_workers(), len(selected))
    print(
        f"[soak] building {len(selected)} property suites "
        f"(profile={args.profile}, target={args.target})...",
        flush=True,
    )
    built = build_suites(selected, args.target, args.profile)

    start = time.monotonic()
    deadline = start + duration_s
    rounds = 0
    total_runs = 0

    print(
        f"[soak] running for {duration_s:.1f}s across {workers} workers (scale={args.scale})...",
        flush=True,
    )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            rounds += 1
            round_seed = secrets.randbits(64)
            futs = [
                pool.submit(
                    run_one,
                    pkg,
                    suite,
                    binary,
                    (round_seed ^ (idx * 0x9E37_79B9_7F4A_7C15)) & 0xFFFF_FFFF_FFFF_FFFF,
                    max(1, args.scale),
                )
                for idx, (pkg, suite, binary) in enumerate(built)
            ]

            for fut in as_completed(futs):
                pkg, suite, seed, rc, stdout, stderr = fut.result()
                total_runs += 1
                if rc != 0:
                    elapsed = time.monotonic() - start
                    print(
                        f"\n[soak] FAIL after {elapsed:.2f}s (round {rounds}, runs={total_runs}): "
                        f"{pkg}::{suite} exit={rc} seed={seed:#018x}",
                        file=sys.stderr,
                    )
                    if stderr.strip():
                        print(stderr.rstrip(), file=sys.stderr)
                    elif stdout.strip():
                        print(stdout.rstrip(), file=sys.stderr)
                    scale_val = max(1, args.scale)
                    print(
                        f"  replay suite: CARBYNE_PROP_SEED={seed:#018x} "
                        f"CARBYNE_PROP_SCALE={scale_val} "
                        f"cargo test -p {pkg} --test {suite}",
                        file=sys.stderr,
                    )
                    return 1

            now = time.monotonic()
            if now >= deadline:
                break

    elapsed = time.monotonic() - start
    print(
        f"[soak] ok: {rounds} rounds, {total_runs} suite runs in {elapsed:.2f}s "
        f"({len(built)} suites, scale={max(1, args.scale)})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ScriptError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(2) from err
