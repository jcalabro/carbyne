from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent

SUITE_NAMES: Final[tuple[str, ...]] = (
    "minimal_entry",
    "relocation_model",
    "relocation_probe",
    "startup_and_mem",
    "entrypoint_abi_probe",
    "cpu_and_invariant_suite",
    "kernel_edge_runner",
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
    "dns_os_suite",
    "tls_suite",
    "tls_os_suite",
    "http_suite",
    "http_os_suite",
    "storage_suite",
    "storage_os_suite",
    "determinism_suite",
    "domain_suite",
    "io_suite",
    "rt_executor_suite",
    "sim_suite",
    "sim_nemesis_gauntlet",
    "golden_digests",
    "uring_torture_suite",
    "rt_conformance_suite",
    "rt_conformance_os_suite",
    "smp_suite",
    "smp_linux_suite",
    "darwin_kernel_suite",
    "process_signal_cli_suite",
    "process_signal_cli_os_suite",
    "e2e_flagship_suite",
    "e2e_flagship_os_suite",
    "storage_dst_suite",
    "storage_dst_os_suite",
)


class ScriptError(RuntimeError):
    pass


def cpu_workers() -> int:
    return os.process_cpu_count() or os.cpu_count() or 4


def require_tool(name: str) -> str:
    resolved = shutil.which(name)
    if resolved is None:
        raise ScriptError(f"required tool not found in PATH: {name}")

    return resolved


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if value is None or value == "":
        raise ScriptError(f"required environment variable is not set: {name}")

    return value


def require_env_path(name: str) -> Path:
    path = Path(require_env(name))
    if not path.exists():
        raise ScriptError(f"path from ${name} does not exist: {path}")

    return path


def run_cmd(
    cmd: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    unset_env: Sequence[str] = (),
    timeout_sec: float | None = None,
    check_rc: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env: dict[str, str] | None = None
    if env is not None or unset_env:
        merged_env = os.environ.copy()
        for key in unset_env:
            merged_env.pop(key, None)

        if env is not None:
            merged_env.update(env)

    try:
        proc = subprocess.run(
            list(cmd),
            cwd=REPO_ROOT,
            env=merged_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        cmd_str = " ".join(cmd)
        raise ScriptError(f"command timed out after {timeout_sec}s: {cmd_str}") from exc

    if check_rc and proc.returncode != 0:
        cmd_str = " ".join(cmd)
        details = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
        raise ScriptError(f"command failed (exit {proc.returncode}): {cmd_str}\n{details}".rstrip())

    return proc


def parse_cargo_binaries(
    json_stream: str,
    *,
    target_triple: str | None = None,
) -> dict[str, Path]:
    binaries: dict[str, Path] = {}
    triple_segment = f"/{target_triple}/" if target_triple is not None else None

    for line in json_stream.splitlines():
        if '"compiler-artifact"' not in line:
            continue

        raw: object = json.loads(line)
        if not isinstance(raw, dict) or raw.get("reason") != "compiler-artifact":
            continue

        executable = raw.get("executable")
        target = raw.get("target")
        if not isinstance(executable, str) or not isinstance(target, dict):
            continue

        name = target.get("name")
        if not isinstance(name, str):
            continue

        if triple_segment is not None and triple_segment not in executable:
            continue

        exe_path = Path(executable)
        if exe_path.is_file():
            binaries[name] = exe_path

    return binaries


def require_binary(
    binaries: Mapping[str, Path],
    name: str,
    *,
    context: str,
    require_executable: bool = True,
) -> Path:
    path = binaries.get(name)
    if path is None or not path.is_file():
        raise ScriptError(f"failed to resolve binary '{name}' ({context})")

    if require_executable and not os.access(path, os.X_OK):
        raise ScriptError(f"resolved binary '{name}' is not executable: {path}")

    return path
