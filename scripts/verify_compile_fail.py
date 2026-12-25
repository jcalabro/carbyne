#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Compile-fail verification for §4.14 target-omitted APIs and type-level safety contracts."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from _lib import REPO_ROOT, ScriptError, cpu_workers, run_cmd


@dataclass(frozen=True)
class BuildArtifact:
    crate: str
    target: str
    features: tuple[str, ...]
    rlib: Path
    dep_dirs: tuple[Path, ...]


@dataclass(frozen=True)
class CompileFailCase:
    name: str
    crate: str
    target: str
    features: tuple[str, ...]
    source: str
    expected_codes: tuple[str, ...]


CASES: tuple[CompileFailCase, ...] = (
    CompileFailCase(
        name="ios_no_os_process",
        crate="carbyne-sys",
        target="aarch64-apple-ios",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::process;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_no_os_signal",
        crate="carbyne-sys",
        target="aarch64-apple-ios",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::signal;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_sim_no_os_process",
        crate="carbyne-sys",
        target="aarch64-apple-ios-sim",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::process;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_sim_no_os_signal",
        crate="carbyne-sys",
        target="aarch64-apple-ios-sim",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::signal;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_device_no_entry_macro",
        crate="carbyne-sys",
        target="aarch64-apple-ios",
        features=(),
        source=(
            "#![no_std]\nfn f(_: carbyne_sys::ProcessArgs) -> i32 { 0 }\ncarbyne_sys::entry!(f);\n"
        ),
        expected_codes=("E0433", "E0425"),
    ),
    CompileFailCase(
        name="ios_no_runtime_process",
        crate="carbyne-runtime",
        target="aarch64-apple-ios",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_runtime::process;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_no_runtime_signal",
        crate="carbyne-runtime",
        target="aarch64-apple-ios",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_runtime::signal;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_sim_no_runtime_process",
        crate="carbyne-runtime",
        target="aarch64-apple-ios-sim",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_runtime::process;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="ios_sim_no_runtime_signal",
        crate="carbyne-runtime",
        target="aarch64-apple-ios-sim",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_runtime::signal;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="hosted_no_os_signal",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=("hosted",),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::signal;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="hosted_no_entry_macro",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=("hosted",),
        source=(
            "#![no_std]\nfn f(_: carbyne_sys::ProcessArgs) -> i32 { 0 }\ncarbyne_sys::entry!(f);\n"
        ),
        expected_codes=("E0433", "E0425"),
    ),
    CompileFailCase(
        name="wasm_no_os_thread",
        crate="carbyne-sys",
        target="wasm32-unknown-unknown",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::thread;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="darwin_no_os_linux",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::linux;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="linux_no_os_darwin",
        crate="carbyne-sys",
        target="x86_64-unknown-linux-gnu",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::os::darwin;\n",
        expected_codes=("E0432", "E0433"),
    ),
    CompileFailCase(
        name="no_public_errno",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::Errno;\n",
        expected_codes=("E0432",),
    ),
    CompileFailCase(
        name="no_public_sys_mod",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=(),
        source="#![no_std]\n#[allow(unused)] use carbyne_sys::sys;\n",
        expected_codes=("E0603", "E0432"),
    ),
    CompileFailCase(
        name="fd_as_raw_hidden",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=(),
        source="#![no_std]\npub fn f(fd: carbyne_sys::Fd) -> i32 { fd.as_raw() }\n",
        expected_codes=("E0624", "E0599"),
    ),
    CompileFailCase(
        name="fd_from_raw_hidden",
        crate="carbyne-sys",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\npub fn f(raw: i32) -> carbyne_sys::Fd { carbyne_sys::Fd::from_raw(raw) }\n"
        ),
        expected_codes=("E0624", "E0599"),
    ),
    CompileFailCase(
        name="darwin_no_thread_pinned",
        crate="carbyne-runtime",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\npub fn f() { let _ = carbyne_runtime::thread::ThreadConfig::pinned(0); }\n"
        ),
        expected_codes=("E0599",),
    ),
    CompileFailCase(
        name="darwin_no_sharded_with_pinning",
        crate="carbyne-runtime",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\n"
            "pub fn f(c: carbyne_runtime::ShardedConfig) { let _ = c.with_pinning(true); }\n"
        ),
        expected_codes=("E0599",),
    ),
    CompileFailCase(
        name="dns_no_default_resolver_config",
        crate="carbyne-dns",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\n"
            "pub fn f() -> carbyne_dns::ResolverConfig<'static> { Default::default() }\n"
        ),
        expected_codes=("E0277",),
    ),
    CompileFailCase(
        name="tls_no_zero_arg_client_config",
        crate="carbyne-tls",
        target="aarch64-apple-darwin",
        features=(),
        source="#![no_std]\npub fn f() { let _ = carbyne_tls::ClientConfig::new(); }\n",
        expected_codes=("E0061",),
    ),
    CompileFailCase(
        name="fd_not_zeroable",
        crate="carbyne",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\n"
            "fn assert_z<T: carbyne::alloc::Zeroable>() {}\n"
            "pub fn f() { assert_z::<carbyne::Fd>(); }\n"
        ),
        expected_codes=("E0277",),
    ),
    CompileFailCase(
        name="keys_reject_fast_rng",
        crate="carbyne",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\n"
            "pub fn f(rng: &mut carbyne::rand::Rng) {\n"
            "    let _ = carbyne::crypto::X25519SecretKey::generate(rng);\n"
            "}\n"
        ),
        expected_codes=("E0308",),
    ),
    CompileFailCase(
        name="secure_rng_not_clone",
        crate="carbyne",
        target="aarch64-apple-darwin",
        features=(),
        source=(
            "#![no_std]\n"
            "fn assert_clone<T: Clone>() {}\n"
            "pub fn f() { assert_clone::<carbyne::rand::SecureRng>(); }\n"
        ),
        expected_codes=("E0277",),
    ),
)


def build_rlib(crate: str, target: str, features: tuple[str, ...]) -> BuildArtifact:
    cmd = [
        "cargo",
        "build",
        "--lib",
        "-p",
        crate,
        "--target",
        target,
        "--message-format=json-render-diagnostics",
    ]
    if features:
        cmd.extend(["--features", ",".join(features)])
    res = run_cmd(cmd)
    rlib_path: Path | None = None
    dep_dirs: set[Path] = set()
    for line in res.stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        tgt = msg.get("target", {})
        for fn in msg.get("filenames", []):
            if fn.endswith((".rlib", ".rmeta")):
                p = Path(fn)
                dep_dirs.add(p.parent)
                if (
                    fn.endswith(".rlib")
                    and tgt.get("name") == crate.replace("-", "_")
                    and "lib" in tgt.get("kind", [])
                ):
                    rlib_path = p
    if rlib_path is None:
        raise ScriptError(f"failed to locate rlib for {crate} ({target}, features={features})")
    dep_dirs.add(rlib_path.parent / "deps")
    return BuildArtifact(
        crate=crate,
        target=target,
        features=features,
        rlib=rlib_path,
        dep_dirs=tuple(sorted(dep_dirs)),
    )


def run_rustc_snippet(
    artifact: BuildArtifact, source: str, work_dir: Path, name: str
) -> subprocess.CompletedProcess[str]:
    src_file = work_dir / f"{name}.rs"
    out_file = work_dir / f"lib{name}.rmeta"
    src_file.write_text(source, encoding="utf-8")
    extern_name = artifact.crate.replace("-", "_")
    cmd = [
        "rustc",
        "--edition=2024",
        "--crate-type=lib",
        "--emit=metadata",
        "--target",
        artifact.target,
        "--extern",
        f"{extern_name}={artifact.rlib}",
    ]
    for d in artifact.dep_dirs:
        if d.exists():
            cmd.extend(["-L", f"dependency={d}"])
    cmd.extend(["-o", str(out_file), str(src_file)])
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def main() -> int:
    needed = sorted({(c.crate, c.target, c.features) for c in CASES})
    artifacts: dict[tuple[str, str, tuple[str, ...]], BuildArtifact] = {}
    for crate, target, features in needed:
        artifacts[(crate, target, features)] = build_rlib(crate, target, features)

    with tempfile.TemporaryDirectory(prefix="carbyne_cf_") as tmp:
        work_dir = Path(tmp)

        # Positive control: verify our rustc invocation accepts a valid snippet.
        ctrl_key = ("carbyne-sys", "aarch64-apple-darwin", ())
        ctrl_proc = run_rustc_snippet(
            artifacts[ctrl_key],
            "#![no_std]\npub fn ok() -> usize { core::mem::size_of::<carbyne_sys::OsError>() }\n",
            work_dir,
            "positive_control",
        )
        if ctrl_proc.returncode != 0:
            sys.stderr.write(f"FAIL: positive control did not compile:\n{ctrl_proc.stderr}\n")
            return 1

        def verify_one(case: CompileFailCase) -> str | None:
            art = artifacts[(case.crate, case.target, case.features)]
            proc = run_rustc_snippet(art, case.source, work_dir, case.name)
            if proc.returncode == 0:
                return f"FAIL [{case.name}]: unexpectedly compiled cleanly!"
            if not any(code in proc.stderr for code in case.expected_codes):
                return (
                    f"FAIL [{case.name}]: failed without expected error code "
                    f"{case.expected_codes}:\n{proc.stderr}"
                )
            return None

        with ThreadPoolExecutor(max_workers=cpu_workers()) as pool:
            errors = [err for err in pool.map(verify_one, CASES) if err is not None]

    if errors:
        for err in errors:
            sys.stderr.write(err + "\n")
        return 1

    print(f"verify_compile_fail ok ({len(CASES)}/{len(CASES)} negative cases + control)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
