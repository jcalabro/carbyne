#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Build and run or `microscope`-profile an `carbyne` benchmark with frame pointers & DWARF.

Examples:
  just profile
  just profile carbyne-crypto
  just profile carbyne-crypto crypto_bench --print-bin
  just profile carbyne-crypto --record /tmp/crypto.usprof -- --filter aes256_gcm
  just profile carbyne-crypto --record /tmp/new.usprof --base /tmp/old.usprof
  just profile carbyne-crypto --record /tmp/aes.usprof --disassemble vaes_gcm_stitch
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from _lib import REPO_ROOT, ScriptError, parse_cargo_binaries, require_tool, run_cmd

HOST_ARCH: Final[str] = platform.machine()
HOST_TARGET: Final[str] = f"{HOST_ARCH}-unknown-linux-gnu"

PROFILING_RUSTFLAGS: Final[str] = (
    "-C linker-flavor=ld "
    "-C target-feature=+crt-static "
    "-C relocation-model=pie "
    "-C panic=abort "
    "-C force-frame-pointers=yes "
    "-C link-arg=-static "
    "-C link-arg=--no-dynamic-linker "
    "-C link-arg=--gc-sections "
    "-C link-arg=-z -C link-arg=noexecstack "
    "-C link-arg=-z -C link-arg=max-page-size=65536 "
    "-C link-arg=--build-id=sha1 "
    "-C link-arg=-z -C link-arg=pack-relative-relocs"
)

DEFAULT_EVENTS: Final[str] = "cycles,instructions,branch-misses,cache-misses"


@dataclass(slots=True)
class ProfileOptions:
    crate: str = "carbyne-sim"
    bench: str | None = None
    target_kind: str = "bench"
    record_out: Path | None = None
    base_profile: Path | None = None
    disassemble: list[str] = field(default_factory=list)
    cpu_spec: str = "auto"
    preset: str = "max"
    rate: str | None = None
    events: str = DEFAULT_EVENTS
    topdown: bool | None = None
    show_report: bool = True
    report_limit: int = 15
    print_bin_only: bool = False
    bench_args: list[str] = field(default_factory=list)


def _read_sysfs_int(path: Path) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except OSError, ValueError:
        return 0


def detect_preferred_pcore() -> int | None:
    if sys.platform != "linux":
        return None

    try:
        allowed = sorted(os.sched_getaffinity(0))
    except AttributeError, OSError:
        return None

    if not allowed:
        return None

    best_key: tuple[int, int, int, int] | None = None
    best_cpu: int | None = None
    sys_cpu = Path("/sys/devices/system/cpu")

    for cpu_id in allowed:
        cpufreq = sys_cpu / f"cpu{cpu_id}" / "cpufreq"
        max_freq = _read_sysfs_int(cpufreq / "cpuinfo_max_freq")
        pref_rank = _read_sysfs_int(cpufreq / "amd_pstate_prefcore_ranking")
        highest_perf = _read_sysfs_int(cpufreq / "amd_pstate_highest_perf") or _read_sysfs_int(
            sys_cpu / f"cpu{cpu_id}" / "acpi_cppc" / "highest_perf"
        )

        # Prefer primary sibling thread (lowest cpu_id) among tied highest-frequency P-cores.
        key = (max_freq, pref_rank, highest_perf, -cpu_id)
        if best_key is None or key > best_key:
            best_key = key
            best_cpu = cpu_id

    return best_cpu


def _resolve_microscope() -> str:
    env_bin = os.environ.get("MICROSCOPE_BIN")
    if env_bin is not None and env_bin != "":
        p = Path(env_bin).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)

        raise ScriptError(f"$MICROSCOPE_BIN is not an executable file: {p}")

    on_path = shutil.which("microscope")
    if on_path is not None:
        return on_path

    home = Path.home()
    for candidate in (
        home / "local" / "bin" / "microscope",
        home / ".local" / "bin" / "microscope",
        home / ".cargo" / "bin" / "microscope",
        Path("/usr/local/bin/microscope"),
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    raise ScriptError(
        "microscope binary not found on PATH or ~/local/bin/microscope (set $MICROSCOPE_BIN)"
    )


def _usage() -> str:
    return (
        "Usage: just profile [CRATE] [BENCH] [OPTIONS] [-- BENCH_ARGS...]\n\n"
        "Target selection:\n"
        "  CRATE                    Workspace crate (default: carbyne-sim)\n"
        "  BENCH                    Benchmark target (auto-detected if crate has one bench)\n"
        "  --crate <CRATE>          Explicit crate name\n"
        "  --bench <NAME>           Explicit [[bench]] target\n"
        "  --example <NAME>         Profile an [[example]] binary instead of a bench\n"
        "  --bin <NAME>             Profile a [[bin]] binary instead of a bench\n"
        "  --test <NAME>            Profile a [[test]] binary instead of a bench\n"
        "  --print-bin              Build and print resolved profiling binary path, then exit\n\n"
        "microscope recording & reporting:\n"
        "  -o, --record <FILE>      Record profile with `microscope record -o <FILE>`\n"
        "  --cpu <ID|auto|none>     Pin target CPU (default: `auto` fastest P-core)\n"
        "  --no-pin                 Disable CPU pinning (equivalent to `--cpu none`)\n"
        "  --preset <prod|dev|max>  microscope sampling preset (default: max)\n"
        "  --rate <HZ>              Override sampling rate in Hz\n"
        "  --event <EVENTS>         Hardware events (default: cycles..cache-misses)\n"
        "  --topdown / --no-topdown Toggle TopDown L1 counters (default: on for x86_64)\n"
        "  --base <BASE.usprof>     Diff recorded profile against BASE.usprof\n"
        "  --disassemble <SYMBOL>   Print annotated hot disassembly for SYMBOL (repeatable)\n"
        "  --limit <N>              Top N functions in microscope report (default: 15)\n"
        "  --no-report              Skip automatic `microscope report` after `--record`\n"
    )


def _parse_cli(argv: list[str]) -> ProfileOptions | None:  # noqa: C901, PLR0912, PLR0915
    opts = ProfileOptions()
    positionals: list[str] = []
    explicit_crate = False
    explicit_target = False

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-h", "--help"):
            print(_usage())
            return None

        if arg == "--":
            opts.bench_args.extend(argv[i + 1 :])
            break

        if arg == "--crate":
            if i + 1 >= len(argv):
                raise ScriptError("--crate requires a crate name")

            opts.crate = argv[i + 1]
            explicit_crate = True
            i += 2
        elif arg in ("--bench", "--example", "--bin", "--test"):
            if i + 1 >= len(argv):
                raise ScriptError(f"{arg} requires a target name")

            opts.target_kind = arg.removeprefix("--")
            opts.bench = argv[i + 1]
            explicit_target = True
            i += 2
        elif arg in ("-o", "--record", "--output"):
            if i + 1 >= len(argv):
                raise ScriptError(f"{arg} requires an output .usprof path")

            opts.record_out = Path(argv[i + 1]).expanduser().resolve()
            i += 2
        elif arg == "--base":
            if i + 1 >= len(argv):
                raise ScriptError("--base requires a baseline .usprof path")

            opts.base_profile = Path(argv[i + 1]).expanduser().resolve()
            i += 2
        elif arg == "--disassemble":
            if i + 1 >= len(argv):
                raise ScriptError("--disassemble requires a symbol substring")

            opts.disassemble.append(argv[i + 1])
            i += 2
        elif arg == "--cpu":
            if i + 1 >= len(argv):
                raise ScriptError("--cpu requires <ID|auto|none>")

            opts.cpu_spec = argv[i + 1]
            i += 2
        elif arg == "--no-pin":
            opts.cpu_spec = "none"
            i += 1
        elif arg == "--preset":
            if i + 1 >= len(argv):
                raise ScriptError("--preset requires <prod|dev|max>")

            opts.preset = argv[i + 1]
            i += 2
        elif arg == "--rate":
            if i + 1 >= len(argv):
                raise ScriptError("--rate requires a numeric Hz rate")

            opts.rate = argv[i + 1]
            i += 2
        elif arg == "--event":
            if i + 1 >= len(argv):
                raise ScriptError("--event requires event name(s)")

            opts.events = argv[i + 1]
            i += 2
        elif arg == "--topdown":
            opts.topdown = True
            i += 1
        elif arg == "--no-topdown":
            opts.topdown = False
            i += 1
        elif arg == "--limit":
            if i + 1 >= len(argv):
                raise ScriptError("--limit requires an integer")

            opts.report_limit = int(argv[i + 1])
            i += 2
        elif arg == "--report":
            opts.show_report = True
            i += 1
        elif arg == "--no-report":
            opts.show_report = False
            i += 1
        elif arg == "--print-bin":
            opts.print_bin_only = True
            i += 1
        elif not arg.startswith("-") and len(positionals) < 2:  # noqa: PLR2004
            positionals.append(arg)
            i += 1
        else:
            # Forward unrecognized flags (e.g. `--filter aes256_gcm`) to the benchmark binary.
            opts.bench_args.append(arg)
            i += 1

    if positionals:
        if not explicit_crate:
            opts.crate = positionals[0]
            if len(positionals) >= 2 and not explicit_target:  # noqa: PLR2004
                opts.bench = positionals[1]
        elif not explicit_target:
            opts.bench = positionals[0]

    if (
        opts.crate == "carbyne-sim"
        and opts.bench is None
        and not positionals
        and not explicit_crate
    ):
        opts.bench = "rt_bench"

    return opts


def _build_profiling_target(opts: ProfileOptions) -> tuple[str, Path]:
    cargo = require_tool("cargo")
    env = {"RUSTFLAGS": PROFILING_RUSTFLAGS}

    if opts.target_kind in ("bench", "test"):
        cmd = [
            cargo,
            "test",
            "--profile",
            "profiling",
            "--no-run",
            "--message-format=json",
            "--target",
            HOST_TARGET,
            "-p",
            opts.crate,
        ]

        if opts.bench is not None:
            cmd.extend([f"--{opts.target_kind}", opts.bench])
        else:
            cmd.append("--benches" if opts.target_kind == "bench" else "--tests")
    else:
        if opts.bench is None:
            raise ScriptError(f"--{opts.target_kind} requires a target name")

        cmd = [
            cargo,
            "build",
            "--profile",
            "profiling",
            "--message-format=json",
            "--target",
            HOST_TARGET,
            "-p",
            opts.crate,
            f"--{opts.target_kind}",
            opts.bench,
        ]

    out = run_cmd(cmd, env=env).stdout
    binaries = parse_cargo_binaries(out, target_triple=HOST_TARGET)
    if opts.bench is not None:
        exe = binaries.get(opts.bench)
        if exe is None:
            avail = ", ".join(sorted(binaries)) or "none"
            raise ScriptError(
                f"target '{opts.bench}' not found in crate '{opts.crate}' (built: {avail})"
            )

        return opts.bench, exe

    if len(binaries) == 1:
        name, exe = next(iter(binaries.items()))
        return name, exe

    if not binaries:
        raise ScriptError(f"crate '{opts.crate}' defines no [[{opts.target_kind}]] targets")

    avail = ", ".join(sorted(binaries))
    raise ScriptError(
        f"crate '{opts.crate}' has multiple {opts.target_kind} targets ({avail}); specify one"
    )


def _resolve_cpu(cpu_spec: str) -> str | None:
    spec = cpu_spec.strip().lower()
    if spec in ("none", "off", "all", ""):
        return None

    if spec == "auto":
        pcore = detect_preferred_pcore()
        return str(pcore) if pcore is not None else None

    return cpu_spec.strip()


def _run_direct(exe: Path, bench_args: list[str], pinned_cpu: str | None) -> int:
    env = os.environ.copy()
    env.setdefault("CARBYNE_BENCH", "full")
    if pinned_cpu is not None and hasattr(os, "sched_setaffinity"):
        try:
            cpus = {int(part) for part in pinned_cpu.split(",")}
        except ValueError:
            cpus = set()
    else:
        cpus = set()

    def _preexec() -> None:
        if sys.platform == "linux" and cpus:
            os.sched_setaffinity(0, cpus)

    proc = subprocess.run(
        [str(exe), *bench_args],
        cwd=REPO_ROOT,
        env=env,
        preexec_fn=_preexec if cpus else None,
        check=False,
    )

    return proc.returncode


def _run_microscope_reports(microscope: str, opts: ProfileOptions, record_out: Path) -> int:
    if opts.show_report:
        rep_cmd = [microscope, "report", "--limit", str(opts.report_limit)]
        if opts.base_profile is not None:
            rep_cmd.extend(["--base", str(opts.base_profile)])

        rep_cmd.append(str(record_out))
        rep = subprocess.run(rep_cmd, cwd=REPO_ROOT, check=False)
        if rep.returncode != 0:
            return rep.returncode

    for sym in opts.disassemble:
        dis_cmd = [
            microscope,
            "report",
            "--disassemble",
            sym,
            "--lines",
            str(record_out),
        ]

        dis = subprocess.run(dis_cmd, cwd=REPO_ROOT, check=False)
        if dis.returncode != 0:
            return dis.returncode

    return 0


def _run_microscope(
    opts: ProfileOptions,
    exe: Path,
    record_out: Path,
    pinned_cpu: str | None,
) -> int:
    microscope = _resolve_microscope()
    record_out.parent.mkdir(parents=True, exist_ok=True)

    use_topdown = opts.topdown if opts.topdown is not None else (HOST_ARCH == "x86_64")
    rec_cmd = [
        microscope,
        "record",
        "--preset",
        opts.preset,
        "-o",
        str(record_out),
    ]

    if pinned_cpu is not None:
        rec_cmd.extend(["--cpu", pinned_cpu])

    if opts.rate is not None:
        rec_cmd.extend(["--rate", opts.rate])

    if opts.events:
        rec_cmd.extend(["--event", opts.events])

    if use_topdown:
        rec_cmd.append("--topdown")

    rec_cmd.extend(["--", str(exe), *opts.bench_args])

    env = os.environ.copy()
    env.setdefault("CARBYNE_BENCH", "full")
    proc = subprocess.run(rec_cmd, cwd=REPO_ROOT, env=env, check=False)
    if proc.returncode != 0:
        return proc.returncode

    return _run_microscope_reports(microscope, opts, record_out)


def main() -> int:
    opts = _parse_cli(sys.argv[1:])
    if opts is None:
        return 0

    target_name, exe = _build_profiling_target(opts)
    if opts.print_bin_only:
        print(exe)
        return 0

    pinned_cpu = _resolve_cpu(opts.cpu_spec)
    pin_label = f" (pinned cpu={pinned_cpu})" if pinned_cpu is not None else " (unpinned)"
    print(f"[profile] {opts.crate}::{target_name} -> {exe}{pin_label}", flush=True)

    if opts.record_out is not None:
        return _run_microscope(opts, exe, opts.record_out, pinned_cpu)

    return _run_direct(exe, opts.bench_args, pinned_cpu)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
