#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Build, audit, and run all iOS-applicable workspace suites + C `.xcframework` host smoke test
inside an ephemeral headless iOS Simulator (`xcrun simctl`)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Final

from _lib import (
    REPO_ROOT,
    ScriptError,
    cpu_workers,
    parse_cargo_binaries,
    require_binary,
    require_tool,
    run_cmd,
)

if TYPE_CHECKING:
    from pathlib import Path

IOS_SIM_TARGET: Final[str] = "aarch64-apple-ios-sim"
DEFAULT_XCODE_DEV_DIR: Final[str] = "/Applications/Xcode.app/Contents/Developer"
VERIFY_DARWIN_ABI: Final[Path] = REPO_ROOT / "scripts" / "verify_darwin_abi.py"
VERIFY_MACHO: Final[Path] = REPO_ROOT / "scripts" / "verify_macho.py"
BUILD_XCFRAMEWORK: Final[Path] = REPO_ROOT / "scripts" / "build_xcframework.py"

# All iOS-applicable workspace test suites (excluding Linux-only and macOS process/signal suites).
IOS_SIM_SUITES: Final[tuple[str, ...]] = (
    "minimal_entry",
    "startup_and_mem",
    "cpu_and_invariant_suite",
    "alloc_suite",
    "math_suite",
    "collections_suite",
    "collections_ext_suite",
    "hash_suite",
    "text_suite",
    "encoding_suite",
    "compress_suite",
    "crypto_suite",
    "ops_suite",
    "debug_suite",
    "cli_suite",
    "net_suite",
    "io_suite",
    "domain_suite",
    "determinism_suite",
    "rt_executor_suite",
    "rt_conformance_suite",
    "rt_conformance_os_suite",
    "smp_suite",
    "darwin_kernel_suite",
    "storage_suite",
    "storage_os_suite",
    "storage_dst_suite",
    "storage_dst_os_suite",
    "dns_suite",
    "dns_os_suite",
    "tls_suite",
    "tls_os_suite",
    "http_suite",
    "http_os_suite",
    "sim_suite",
    "sim_nemesis_gauntlet",
    "golden_digests",
    "process_signal_cli_suite",
    "e2e_flagship_suite",
)

SYSTEM_TRUST_IOS_SUITES: Final[frozenset[str]] = frozenset({"tls_os_suite", "http_suite"})


def _xcode_env() -> dict[str, str]:
    env = os.environ.copy()
    dev_dir = env.get("DEVELOPER_DIR", "")
    if not dev_dir or dev_dir.startswith("/nix/store/"):
        env["DEVELOPER_DIR"] = DEFAULT_XCODE_DEV_DIR
    env.pop("SDKROOT", None)
    return env


def _build_ios_sim_suites(cargo: str, *, release: bool) -> dict[str, Path]:
    cmd = [
        cargo,
        "build",
        "--workspace",
        "--target",
        IOS_SIM_TARGET,
        "--tests",
        "--message-format=json-render-diagnostics",
    ]
    if release:
        cmd.insert(3, "--release")
    res = run_cmd(cmd)
    found = parse_cargo_binaries(res.stdout, target_triple=IOS_SIM_TARGET)
    resolved: dict[str, Path] = {}
    for name in IOS_SIM_SUITES:
        resolved[name] = require_binary(found, name, context=IOS_SIM_TARGET)
    return resolved


def _audit_ios_sim_suites(uv: str, binaries: dict[str, Path]) -> None:
    def audit_one(name: str, path: Path) -> None:
        cmd = [
            uv,
            "run",
            "--no-project",
            "--script",
            str(VERIFY_MACHO),
            "--platform",
            "iossimulator",
            "--minos",
            "18.4",
            "--binary",
            str(path),
        ]
        if name in SYSTEM_TRUST_IOS_SUITES:
            cmd.append("--allow-security")
        run_cmd(cmd)

    with ThreadPoolExecutor(max_workers=cpu_workers()) as pool:
        futs = [pool.submit(audit_one, name, path) for name, path in sorted(binaries.items())]
        for fut in futs:
            fut.result()


def _pick_supported_iphone(runtime: dict[str, object]) -> str | None:
    supported = runtime.get("supportedDeviceTypes")
    if not isinstance(supported, list):
        return None
    for dt in supported:
        if (
            isinstance(dt, dict)
            and isinstance(dt.get("identifier"), str)
            and "SimDeviceType.iPhone-" in dt["identifier"]
        ):
            return str(dt["identifier"])
    return None


def _select_runtime(env: dict[str, str], pinned: str | None) -> tuple[str, str, str | None]:
    raw = run_cmd(["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"], env=env).stdout
    data = json.loads(raw)
    runtimes = data.get("runtimes", [])
    ios_runtimes = [
        rt
        for rt in runtimes
        if isinstance(rt, dict)
        and rt.get("isAvailable") is True
        and isinstance(rt.get("identifier"), str)
        and rt["identifier"].startswith("com.apple.CoreSimulator.SimRuntime.iOS-")
    ]
    if not ios_runtimes:
        raise ScriptError(
            "no available iOS Simulator runtime found via `xcrun simctl list runtimes`; "
            "install one with `xcodebuild -downloadPlatform iOS` or pass `--build-only`"
        )

    if pinned is not None:
        for rt in ios_runtimes:
            if pinned in (rt.get("identifier"), rt.get("buildversion"), rt.get("version")):
                return (
                    str(rt["identifier"]),
                    str(rt.get("buildversion", "unknown")),
                    _pick_supported_iphone(rt),
                )
        avail = [f"{rt.get('identifier')} (build {rt.get('buildversion')})" for rt in ios_runtimes]
        raise ScriptError(f"pinned iOS Simulator runtime {pinned!r} not found; available: {avail}")

    chosen = ios_runtimes[-1]
    return (
        str(chosen["identifier"]),
        str(chosen.get("buildversion", "unknown")),
        _pick_supported_iphone(chosen),
    )


def _select_device_type(env: dict[str, str]) -> str:
    raw = run_cmd(["/usr/bin/xcrun", "simctl", "list", "devicetypes", "--json"], env=env).stdout
    data = json.loads(raw)
    dtypes = data.get("devicetypes", [])
    iphones = [
        dt
        for dt in dtypes
        if isinstance(dt, dict)
        and isinstance(dt.get("identifier"), str)
        and "SimDeviceType.iPhone-" in dt["identifier"]
    ]
    if not iphones:
        raise ScriptError(
            "no iPhone simulator device type found via `xcrun simctl list devicetypes`"
        )
    # `simctl list devicetypes` orders newest models first and oldest (often unsupported) last.
    return str(iphones[0]["identifier"])


def _run_in_ephemeral_simulator(
    env: dict[str, str],
    binaries: dict[str, Path],
    smoke_bin: Path,
    *,
    pinned_runtime: str | None,
) -> None:
    runtime_id, runtime_build, supported_device = _select_runtime(env, pinned_runtime)
    device_type = supported_device or _select_device_type(env)
    device_name = f"carbyne-ci-{os.getpid()}"

    udid = run_cmd(
        ["/usr/bin/xcrun", "simctl", "create", device_name, device_type, runtime_id],
        env=env,
    ).stdout.strip()
    if not udid:
        raise ScriptError("`xcrun simctl create` returned an empty UDID")

    print(
        f"booting ephemeral iOS Simulator {device_name} "
        f"({udid}, {runtime_id} build {runtime_build})"
    )
    try:
        run_cmd(["/usr/bin/xcrun", "simctl", "boot", udid], env=env)
        run_cmd(["/usr/bin/xcrun", "simctl", "bootstatus", udid, "-b"], env=env, timeout_sec=180)

        run_list: list[tuple[str, Path]] = [
            *sorted(binaries.items()),
            ("ios_host_smoke_sim", smoke_bin),
        ]
        for name, path in run_list:
            t0 = time.monotonic()
            run_cmd(
                ["/usr/bin/xcrun", "simctl", "spawn", udid, str(path)],
                env=env,
                timeout_sec=180,
            )
            ms = int((time.monotonic() - t0) * 1000)
            print(f"  [IOS-SIM PASS {ms:5d} ms] {name}")
    finally:
        run_cmd(["/usr/bin/xcrun", "simctl", "shutdown", udid], env=env, check_rc=False)
        run_cmd(["/usr/bin/xcrun", "simctl", "delete", udid], env=env, check_rc=False)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Build, audit, and run iOS Simulator test suites + C .xcframework smoke test."
    )
    parser.add_argument(
        "--build-only",
        action="store_true",
        help="Verify iOS ABI, .xcframework, suites, and Mach-O gates without booting simctl.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Build workspace iOS simulator suites in debug profile instead of --release.",
    )
    parser.add_argument(
        "--runtime",
        default=os.environ.get("CARBYNE_IOS_SIM_RUNTIME") or None,
        help="Pin iOS Simulator runtime identifier, version, or buildversion.",
    )
    args = parser.parse_args(argv)

    if platform.system() != "Darwin":
        print(f"ios_sim skipped on {platform.system()}")
        return 0

    cargo = require_tool("cargo")
    uv = require_tool("uv")
    smoke_bin = REPO_ROOT / "target" / "xcframework" / "ios_host_smoke_sim"

    # 1. Verify iOS device & simulator SDK ABIs against pinned headers.
    run_cmd([uv, "run", "--no-project", "--script", str(VERIFY_DARWIN_ABI), "--sdk", "all-ios"])

    # 2. Package & audit Carbyne.xcframework + linked iOS simulator C host smoke binary.
    run_cmd(
        [
            uv,
            "run",
            "--no-project",
            "--script",
            str(BUILD_XCFRAMEWORK),
            "--smoke-bin",
            str(smoke_bin),
        ]
    )

    # 3. Build and Mach-O audit all iOS-applicable workspace test suites.
    binaries = _build_ios_sim_suites(cargo, release=not args.debug)
    _audit_ios_sim_suites(uv, binaries)

    if args.build_only:
        print(
            f"ios_sim build-only ok ({len(binaries)} iOS sim suites + Carbyne.xcframework + "
            f"ios_host_smoke_sim compiled and passed ABI + Mach-O minos=18.4 gates)"
        )
        return 0

    # 4. Provision ephemeral headless iOS Simulator, run all suites + C host smoke, and tear down.
    _run_in_ephemeral_simulator(_xcode_env(), binaries, smoke_bin, pinned_runtime=args.runtime)
    print(f"ios_sim ok ({len(binaries)} workspace suites + ios_host_smoke_sim passed under simctl)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
