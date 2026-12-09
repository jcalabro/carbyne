#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Build and audit `target/xcframework/Carbyne.xcframework` (iOS device + iOS simulator).

Packages the `tools/carbyne-embed` `--release` (`--features hosted`) staticlib archives, C header,
modulemap, and `PrivacyInfo.xcprivacy` into static `.framework` slices via `xcodebuild
-create-xcframework`, audits both archives with `verify_macho.py` (`IOS` / `IOSSIMULATOR`,
`minos 18.4`, `apple-a12` ISA purity), and links `tools/ios-host-smoke/main.c` against the
simulator slice to verify end-to-end framework consumption.
"""

from __future__ import annotations

import argparse
import os
import platform
import plistlib
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Final

from _lib import REPO_ROOT, ScriptError, require_tool, run_cmd

EMBED_DIR: Final[Path] = REPO_ROOT / "tools" / "carbyne-embed"
EMBED_MANIFEST: Final[Path] = EMBED_DIR / "Cargo.toml"
EMBED_HEADER: Final[Path] = EMBED_DIR / "include" / "carbyne_embed.h"
EMBED_MODULEMAP: Final[Path] = EMBED_DIR / "include" / "module.modulemap"
PRIVACY_MANIFEST: Final[Path] = EMBED_DIR / "PrivacyInfo.xcprivacy"
HOST_SMOKE_C: Final[Path] = REPO_ROOT / "tools" / "ios-host-smoke" / "main.c"
VERIFY_MACHO: Final[Path] = REPO_ROOT / "scripts" / "verify_macho.py"

IOS_DEVICE_TARGET: Final[str] = "aarch64-apple-ios"
IOS_SIM_TARGET: Final[str] = "aarch64-apple-ios-sim"
DEFAULT_OUT: Final[Path] = REPO_ROOT / "target" / "xcframework" / "Carbyne.xcframework"
DEFAULT_XCODE_DEV_DIR: Final[str] = "/Applications/Xcode.app/Contents/Developer"


def _xcode_env() -> dict[str, str]:
    env = os.environ.copy()
    dev_dir = env.get("DEVELOPER_DIR", "")
    if not dev_dir or dev_dir.startswith("/nix/store/"):
        env["DEVELOPER_DIR"] = DEFAULT_XCODE_DEV_DIR
    env.pop("SDKROOT", None)
    return env


def _framework_info_plist(*, is_sim: bool) -> bytes:
    platform_name = "iPhoneSimulator" if is_sim else "iPhoneOS"
    payload = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": "Carbyne",
        "CFBundleIdentifier": "dev.carbyne.Carbyne",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "Carbyne",
        "CFBundlePackageType": "FMWK",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "CFBundleSupportedPlatforms": [platform_name],
        "MinimumOSVersion": "18.4",
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML)


def _stage_framework(stage_dir: Path, archive_path: Path, *, is_sim: bool) -> Path:
    fw_dir = stage_dir / "Carbyne.framework"
    headers_dir = fw_dir / "Headers"
    modules_dir = fw_dir / "Modules"
    headers_dir.mkdir(parents=True, exist_ok=True)
    modules_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(archive_path, fw_dir / "Carbyne")
    shutil.copy2(EMBED_HEADER, headers_dir / "carbyne_embed.h")
    shutil.copy2(EMBED_MODULEMAP, modules_dir / "module.modulemap")
    shutil.copy2(PRIVACY_MANIFEST, fw_dir / "PrivacyInfo.xcprivacy")
    (fw_dir / "Info.plist").write_bytes(_framework_info_plist(is_sim=is_sim))
    return fw_dir


def _verify_privacy_manifest(path: Path) -> None:
    if not path.is_file():
        raise ScriptError(f"missing PrivacyInfo.xcprivacy at {path}")
    data = plistlib.loads(path.read_bytes())
    accessed = data.get("NSPrivacyAccessedAPITypes")
    if not isinstance(accessed, list):
        raise ScriptError(f"{path}: missing NSPrivacyAccessedAPITypes array")
    categories = {
        entry.get("NSPrivacyAccessedAPIType") for entry in accessed if isinstance(entry, dict)
    }
    required = {
        "NSPrivacyAccessedAPICategorySystemBootTime",
        "NSPrivacyAccessedAPICategoryFileTimestamp",
    }
    missing = required - categories
    if missing:
        raise ScriptError(f"{path}: missing required privacy categories: {sorted(missing)}")


def _build_staticlib(cargo: str, target: str) -> Path:
    run_cmd(
        [
            cargo,
            "build",
            "--manifest-path",
            str(EMBED_MANIFEST),
            "--release",
            "--target",
            target,
        ]
    )
    archive = EMBED_DIR / "target" / target / "release" / "libcarbyne_embed.a"
    if not archive.is_file():
        raise ScriptError(f"expected staticlib not found: {archive}")
    return archive


def _audit_archive(uv: str, archive: Path, *, platform_name: str) -> None:
    run_cmd(
        [
            uv,
            "run",
            "--no-project",
            "--script",
            str(VERIFY_MACHO),
            "--platform",
            platform_name,
            "--minos",
            "18.4",
            "--binary",
            str(archive),
        ]
    )


def _link_and_audit_ios_sim_smoke(uv: str, xcframework: Path, out_bin: Path) -> None:
    env = _xcode_env()
    xcrun = "/usr/bin/xcrun"
    sim_sdk = run_cmd(
        [xcrun, "--sdk", "iphonesimulator", "--show-sdk-path"], env=env
    ).stdout.strip()
    sim_clang = run_cmd(
        [xcrun, "--sdk", "iphonesimulator", "--find", "clang"], env=env
    ).stdout.strip()
    sim_slice = xcframework / "ios-arm64-simulator"
    if not (sim_slice / "Carbyne.framework").is_dir():
        raise ScriptError(f"missing ios-arm64-simulator slice in {xcframework}")

    out_bin.parent.mkdir(parents=True, exist_ok=True)
    run_cmd(
        [
            sim_clang,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-target",
            "arm64-apple-ios18.4-simulator",
            "-isysroot",
            sim_sdk,
            "-F",
            str(sim_slice),
            "-I",
            str(sim_slice / "Carbyne.framework" / "Headers"),
            str(HOST_SMOKE_C),
            "-framework",
            "Carbyne",
            "-Wl,-dead_strip,-dead_strip_dylibs",
            "-o",
            str(out_bin),
        ],
        env=env,
    )

    run_cmd(
        [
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
            str(out_bin),
        ]
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Build and audit Carbyne.xcframework for iOS device + simulator."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUT,
        help=f"Output .xcframework path (default: {DEFAULT_OUT})",
    )
    parser.add_argument(
        "--smoke-bin",
        type=Path,
        default=REPO_ROOT / "target" / "xcframework" / "ios_host_smoke_sim",
        help="Path to write the linked iOS simulator C host smoke executable.",
    )
    args = parser.parse_args(argv)

    if platform.system() != "Darwin":
        print(f"build_xcframework skipped on {platform.system()}")
        return 0

    cargo = require_tool("cargo")
    uv = require_tool("uv")
    _verify_privacy_manifest(PRIVACY_MANIFEST)

    ios_dev_a = _build_staticlib(cargo, IOS_DEVICE_TARGET)
    ios_sim_a = _build_staticlib(cargo, IOS_SIM_TARGET)

    _audit_archive(uv, ios_dev_a, platform_name="ios")
    _audit_archive(uv, ios_sim_a, platform_name="iossimulator")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        shutil.rmtree(out_path)

    env = _xcode_env()
    with tempfile.TemporaryDirectory(prefix="carbyne-xcfw-") as tmp:
        tmp_path = Path(tmp)
        dev_fw = _stage_framework(tmp_path / "ios-device", ios_dev_a, is_sim=False)
        sim_fw = _stage_framework(tmp_path / "ios-sim", ios_sim_a, is_sim=True)
        run_cmd(
            [
                "/usr/bin/xcodebuild",
                "-create-xcframework",
                "-framework",
                str(dev_fw),
                "-framework",
                str(sim_fw),
                "-output",
                str(out_path),
            ],
            env=env,
        )

    # Validate packaged .xcframework slices and PrivacyInfo.xcprivacy manifests.
    for slice_name in ("ios-arm64", "ios-arm64-simulator"):
        slice_fw = out_path / slice_name / "Carbyne.framework"
        if not (slice_fw / "Carbyne").is_file():
            raise ScriptError(f"missing binary in {slice_fw}")
        if not (slice_fw / "Headers" / "carbyne_embed.h").is_file():
            raise ScriptError(f"missing header in {slice_fw}")
        _verify_privacy_manifest(slice_fw / "PrivacyInfo.xcprivacy")

    _link_and_audit_ios_sim_smoke(uv, out_path, args.smoke_bin)

    print(
        f"build_xcframework ok ({out_path}: ios-arm64 + ios-arm64-simulator slices, "
        f"PrivacyInfo.xcprivacy, Mach-O minos=18.4 + apple-a12 ISA purity, "
        f"and linked {args.smoke_bin.name} verified)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
