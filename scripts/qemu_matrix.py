#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from _lib import (
    REPO_ROOT,
    ScriptError,
    cpu_workers,
    parse_cargo_binaries,
    require_binary,
    require_env_path,
    require_tool,
    run_cmd,
)
from verify_elf import ARM64_TARGET, X86_TARGET, verify_suite_binaries

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

BASE_RUSTFLAGS: Final[str] = (
    "-C linker-flavor=ld "
    "-C target-feature=+crt-static "
    "-C relocation-model=pie "
    "-C panic=abort "
    "-C link-arg=-static "
    "-C link-arg=--no-dynamic-linker "
    "-C link-arg=--gc-sections "
    "-C link-arg=-z -C link-arg=noexecstack "
    "-C link-arg=-z -C link-arg=max-page-size=65536 "
    "-C link-arg=--build-id=none "
    "-C link-arg=-z -C link-arg=pack-relative-relocs"
)

X86_ISA_LEVELS: Final[tuple[str, ...]] = ("v2", "v3", "v4")

X86_USER_CPUS: Final[tuple[str, ...]] = (
    "qemu64",
    "Opteron_G1",
    "Conroe",
    "Nehalem",
    "Haswell",
    "Skylake-Server",
    "SapphireRapids",
    "EPYC-Genoa",
    "max",
)

ARM64_USER_CPUS: Final[tuple[str, ...]] = (
    "cortex-a53",
    "cortex-a72",
    "neoverse-n1",
    "max",
)

X86_KERNEL_FAULT_RE: Final[re.Pattern[str]] = re.compile(
    r"Kernel panic|Oops:|general protection fault|invalid opcode|segfault at"
)

ARM64_KERNEL_FAULT_RE: Final[re.Pattern[str]] = re.compile(
    r"Kernel panic|Unable to handle kernel|Unhandled fault"
)

PID1_TIMEOUT_SEC: Final[float] = 60.0
X86_VM_TIMEOUT_SEC: Final[float] = 120.0
ARM64_VM_TIMEOUT_SEC: Final[float] = 180.0
SERIAL_TAIL_LINES: Final[int] = 60
USER_SUBPOOL_WORKERS: Final[int] = 4
X86_TCG_SHARD1_MAX_ID: Final[int] = 22

GUEST_USERS: Final[str] = "root:x:0:0:root:/:/bin/sh\nrunner:x:1000:1000:runner:/tmp:/bin/sh\n"
GUEST_GROUPS: Final[str] = "root:x:0:\nrunner:x:1000:\n"

MUSL_X86_INIT: Final[str] = """#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o mode=1777,size=64m tmpfs /tmp
mkdir -p /tmp/carbyne_full
mount -t tmpfs -o mode=1777,size=64k tmpfs /tmp/carbyne_full
/bin/busybox ip link set lo up 2>/dev/null \\
    || /bin/busybox ifconfig lo 127.0.0.1 up 2>/dev/null || true

if [ -w /proc/sys/vm/mmap_min_addr ]; then
    echo 65536 > /proc/sys/vm/mmap_min_addr
fi
if [ -w /proc/sys/debug/exception-trace ]; then
    echo 0 > /proc/sys/debug/exception-trace
fi

UNAME_R="$(uname -r)"
CPU_MODEL="$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs || echo unknown)"
CPU_FLAGS="$(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2- || true)"
echo "GUEST_INFO kernel=$UNAME_R cpu=$CPU_MODEL"

/opt/carbyne/minimal_entry
[ "$(/opt/carbyne/relocation_probe)" = "relocation_probe ok" ]
[ "$(/opt/carbyne/relocation_model)" = "relocation_model ok" ]
[ "$(/opt/carbyne/startup_and_mem)" = "startup_and_mem ok" ]
[ "$(/opt/carbyne/cpu_and_invariant_suite)" = "cpu_and_invariant_suite ok" ]
[ "$(/opt/carbyne/alloc_suite)" = "alloc_suite ok" ]
[ "$(/opt/carbyne/math_suite)" = "math_suite ok" ]
[ "$(/opt/carbyne/collections_suite)" = "collections_suite ok" ]
[ "$(/opt/carbyne/collections_ext_suite)" = "collections_ext_suite ok" ]
[ "$(/opt/carbyne/hash_suite)" = "hash_suite ok" ]
[ "$(/opt/carbyne/text_suite)" = "text_suite ok" ]
[ "$(/opt/carbyne/encoding_suite)" = "encoding_suite ok" ]
[ "$(/opt/carbyne/compress_suite)" = "compress_suite ok" ]
[ "$(/opt/carbyne/crypto_suite)" = "crypto_suite ok" ]
[ "$(/opt/carbyne/ops_suite)" = "ops_suite ok" ]
[ "$(/opt/carbyne/debug_suite)" = "debug_suite ok" ]
[ "$(/opt/carbyne/cli_suite)" = "cli_suite ok" ]
[ "$(/opt/carbyne/net_suite)" = "net_suite ok" ]
[ "$(/opt/carbyne/dns_suite)" = "dns_suite ok" ]
[ "$(/opt/carbyne/dns_os_suite)" = "dns_os_suite ok" ]
[ "$(/opt/carbyne/tls_suite)" = "tls_suite ok" ]
[ "$(/opt/carbyne/tls_os_suite)" = "tls_os_suite ok" ]
[ "$(/opt/carbyne/http_suite)" = "http_suite ok" ]
[ "$(/opt/carbyne/http_os_suite)" = "http_os_suite ok" ]
[ "$(/opt/carbyne/storage_suite)" = "storage_suite ok" ]
[ "$(/opt/carbyne/storage_os_suite)" = "storage_os_suite ok" ]
[ "$(/opt/carbyne/storage_dst_suite)" = "storage_dst_suite ok" ]
[ "$(/opt/carbyne/storage_dst_os_suite)" = "storage_dst_os_suite ok" ]
[ "$(/opt/carbyne/determinism_suite)" = "determinism_suite ok" ]
[ "$(/opt/carbyne/domain_suite)" = "domain_suite ok" ]
[ "$(/opt/carbyne/io_suite)" = "io_suite ok" ]
[ "$(/opt/carbyne/rt_executor_suite)" = "rt_executor_suite ok" ]
[ "$(/opt/carbyne/sim_suite)" = "sim_suite ok" ]
[ "$(/opt/carbyne/sim_nemesis_gauntlet)" = "sim_nemesis_gauntlet ok (8/8 mutants killed)" ]
[ "$(/opt/carbyne/golden_digests --quick-vm)" = "golden_digests ok" ]
[ "$(/opt/carbyne/rt_conformance_suite)" = "rt_conformance_suite ok (76/76 scenarios)" ]
[ "$(/opt/carbyne/rt_conformance_os_suite)" = "rt_conformance_os_suite ok (76/76 scenarios)" ]
[ "$(/opt/carbyne/smp_suite)" = "smp_suite ok" ]
[ "$(/opt/carbyne/process_signal_cli_suite)" = "process_signal_cli_suite ok" ]
CMDLINE="$(cat /proc/cmdline)"
case " $CMDLINE " in
    *" carbyne_full_uring=1 "*)
        [ "$(/opt/carbyne/uring_torture_suite)" = "uring_torture_suite ok" ]
        [ "$(/opt/carbyne/smp_linux_suite)" = "smp_linux_suite ok" ]
        [ "$(/opt/carbyne/process_signal_cli_os_suite)" = "process_signal_cli_os_suite ok" ]
        [ "$(/opt/carbyne/e2e_flagship_suite)" = "e2e_flagship_suite ok" ]
        [ "$(/opt/carbyne/e2e_flagship_os_suite)" = "e2e_flagship_os_suite ok" ]
        ;;
    *)
        [ "$(/opt/carbyne/uring_torture_suite --quick-vm)" = "uring_torture_suite ok" ]
        [ "$(/opt/carbyne/smp_linux_suite --quick-vm)" = "smp_linux_suite ok" ]
        OUT="$(/opt/carbyne/process_signal_cli_os_suite --quick-vm)"
        [ "$OUT" = "process_signal_cli_os_suite ok" ]
        [ "$(/opt/carbyne/e2e_flagship_suite --quick-vm)" = "e2e_flagship_suite ok" ]
        [ "$(/opt/carbyne/e2e_flagship_os_suite --quick-vm)" = "e2e_flagship_os_suite ok" ]
        ;;
esac
[ "$(/opt/carbyne/probe_debug)" = "entrypoint_abi_probe ok" ]
OUT="$(
    CARBYNE_EXPECT_ENV=vm_env_val CARBYNE_PROBE_VAR=vm_env_val CARBYNE_REQUIRE_ARG=vm_arg_val \\
        /opt/carbyne/probe_release --expect-arg vm_arg_val
)"
[ "$OUT" = "entrypoint_abi_probe ok" ]

set +e
/opt/carbyne/probe_release --exit-code 42 >/tmp/probe42.out
RC=$?
set -e
[ "$RC" -eq 42 ]
[ "$(cat /tmp/probe42.out)" = "entrypoint_abi_probe ok" ]

[ "$(/opt/carbyne/kernel_edge_runner)" = "kernel_edge_runner ok" ]

OUT="$(
    setuidgid 1000:1000 env \\
        CARBYNE_EXPECT_ENV=u1000 CARBYNE_PROBE_VAR=u1000 CARBYNE_REQUIRE_ARG=a1000 \\
        /opt/carbyne/probe_release --expect-arg a1000
)"
[ "$OUT" = "entrypoint_abi_probe ok" ]
[ "$(setuidgid 1000:1000 /opt/carbyne/kernel_edge_runner)" = "kernel_edge_runner ok" ]
[ "$(setuidgid 1000:1000 /opt/carbyne/uring_torture_suite --quick-vm)" = "uring_torture_suite ok" ]
[ "$(setuidgid 1000:1000 /opt/carbyne/smp_linux_suite --quick-vm)" = "smp_linux_suite ok" ]
OUT="$(setuidgid 1000:1000 /opt/carbyne/process_signal_cli_os_suite --quick-vm)"
[ "$OUT" = "process_signal_cli_os_suite ok" ]
OUT="$(setuidgid 1000:1000 /opt/carbyne/e2e_flagship_os_suite --quick-vm)"
[ "$OUT" = "e2e_flagship_os_suite ok" ]

case " $CMDLINE " in
    *" carbyne_expect_la57=1 "*)
        echo "$CPU_FLAGS" | grep -qw la57
        echo "LA57_VERIFIED=1"
        ;;
esac
case " $CMDLINE " in
    *" carbyne_isa=v2 "*)
        [ "$(/opt/carbyne/probe_v2)" = "entrypoint_abi_probe ok" ]
        ;;
    *" carbyne_isa=v3 "*)
        [ "$(/opt/carbyne/probe_v2)" = "entrypoint_abi_probe ok" ]
        [ "$(/opt/carbyne/probe_v3)" = "entrypoint_abi_probe ok" ]
        ;;
    *" carbyne_isa=v4 "*)
        [ "$(/opt/carbyne/probe_v2)" = "entrypoint_abi_probe ok" ]
        [ "$(/opt/carbyne/probe_v3)" = "entrypoint_abi_probe ok" ]
        if echo "$CPU_FLAGS" | grep -qw avx512f; then
            [ "$(/opt/carbyne/probe_v4)" = "entrypoint_abi_probe ok" ]
            echo "AVX512_EXECUTED=1"
        fi
        ;;
esac

echo "CARBYNE_VM_PASS"
/bin/busybox usleep 50000 2>/dev/null || sleep 1
echo o > /proc/sysrq-trigger
sleep 2
"""

GNU_X86_INIT: Final[str] = """#!/bin/bash
set -euo pipefail
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox mount -t tmpfs -o mode=1777,size=64m tmpfs /tmp
/bin/busybox mkdir -p /tmp/carbyne_full
/bin/busybox mount -t tmpfs -o mode=1777,size=64k tmpfs /tmp/carbyne_full
/bin/busybox ip link set lo up 2>/dev/null \\
    || /bin/busybox ifconfig lo 127.0.0.1 up 2>/dev/null || true

if [[ -w /proc/sys/debug/exception-trace ]]; then
    echo 0 > /proc/sys/debug/exception-trace
fi
echo "GNU_OS bash=$BASH_VERSION kernel=$(/bin/uname -r)"
[[ "$(/opt/carbyne/relocation_probe)" == "relocation_probe ok" ]]
[[ "$(/opt/carbyne/relocation_model)" == "relocation_model ok" ]]
[[ "$(/opt/carbyne/startup_and_mem)" == "startup_and_mem ok" ]]
[[ "$(/opt/carbyne/cpu_and_invariant_suite)" == "cpu_and_invariant_suite ok" ]]
[[ "$(/opt/carbyne/alloc_suite)" == "alloc_suite ok" ]]
[[ "$(/opt/carbyne/math_suite)" == "math_suite ok" ]]
[[ "$(/opt/carbyne/collections_suite)" == "collections_suite ok" ]]
[[ "$(/opt/carbyne/collections_ext_suite)" == "collections_ext_suite ok" ]]
[[ "$(/opt/carbyne/hash_suite)" == "hash_suite ok" ]]
[[ "$(/opt/carbyne/text_suite)" == "text_suite ok" ]]
[[ "$(/opt/carbyne/encoding_suite)" == "encoding_suite ok" ]]
[[ "$(/opt/carbyne/compress_suite)" == "compress_suite ok" ]]
[[ "$(/opt/carbyne/crypto_suite)" == "crypto_suite ok" ]]
[[ "$(/opt/carbyne/ops_suite)" == "ops_suite ok" ]]
[[ "$(/opt/carbyne/debug_suite)" == "debug_suite ok" ]]
[[ "$(/opt/carbyne/cli_suite)" == "cli_suite ok" ]]
[[ "$(/opt/carbyne/net_suite)" == "net_suite ok" ]]
[[ "$(/opt/carbyne/dns_suite)" == "dns_suite ok" ]]
[[ "$(/opt/carbyne/dns_os_suite)" == "dns_os_suite ok" ]]
[[ "$(/opt/carbyne/tls_suite)" == "tls_suite ok" ]]
[[ "$(/opt/carbyne/tls_os_suite)" == "tls_os_suite ok" ]]
[[ "$(/opt/carbyne/http_suite)" == "http_suite ok" ]]
[[ "$(/opt/carbyne/http_os_suite)" == "http_os_suite ok" ]]
[[ "$(/opt/carbyne/storage_suite)" == "storage_suite ok" ]]
[[ "$(/opt/carbyne/storage_os_suite)" == "storage_os_suite ok" ]]
[[ "$(/opt/carbyne/storage_dst_suite)" == "storage_dst_suite ok" ]]
[[ "$(/opt/carbyne/storage_dst_os_suite)" == "storage_dst_os_suite ok" ]]
[[ "$(/opt/carbyne/determinism_suite)" == "determinism_suite ok" ]]
[[ "$(/opt/carbyne/domain_suite)" == "domain_suite ok" ]]
[[ "$(/opt/carbyne/io_suite)" == "io_suite ok" ]]
[[ "$(/opt/carbyne/rt_executor_suite)" == "rt_executor_suite ok" ]]
[[ "$(/opt/carbyne/sim_suite)" == "sim_suite ok" ]]
[[ "$(/opt/carbyne/sim_nemesis_gauntlet)" == "sim_nemesis_gauntlet ok (8/8 mutants killed)" ]]
[[ "$(/opt/carbyne/golden_digests --quick-vm)" == "golden_digests ok" ]]
[[ "$(/opt/carbyne/rt_conformance_suite)" == "rt_conformance_suite ok (76/76 scenarios)" ]]
[[ "$(/opt/carbyne/rt_conformance_os_suite)" == "rt_conformance_os_suite ok (76/76 scenarios)" ]]
[[ "$(/opt/carbyne/uring_torture_suite --quick-vm)" == "uring_torture_suite ok" ]]
[[ "$(/opt/carbyne/smp_suite)" == "smp_suite ok" ]]
[[ "$(/opt/carbyne/smp_linux_suite --quick-vm)" == "smp_linux_suite ok" ]]
[[ "$(/opt/carbyne/process_signal_cli_suite)" == "process_signal_cli_suite ok" ]]
[[ "$(/opt/carbyne/process_signal_cli_os_suite --quick-vm)" == "process_signal_cli_os_suite ok" ]]
[[ "$(/opt/carbyne/e2e_flagship_suite --quick-vm)" == "e2e_flagship_suite ok" ]]
[[ "$(/opt/carbyne/e2e_flagship_os_suite --quick-vm)" == "e2e_flagship_os_suite ok" ]]
OUT="$(
    CARBYNE_EXPECT_ENV=gnu_glibc CARBYNE_PROBE_VAR=gnu_glibc CARBYNE_REQUIRE_ARG=gnu_arg \\
        /opt/carbyne/probe_release --expect-arg gnu_arg
)"
[[ "$OUT" == "entrypoint_abi_probe ok" ]]
[[ "$(/opt/carbyne/kernel_edge_runner)" == "kernel_edge_runner ok" ]]
CHROOT_OUT="$(/bin/chroot --userspec=1000:1000 / /opt/carbyne/probe_release)"
[[ "$CHROOT_OUT" == "entrypoint_abi_probe ok" ]]

echo "CARBYNE_GNU_OS_PASS"
/bin/busybox usleep 50000 2>/dev/null || /bin/sleep 1
echo o > /proc/sysrq-trigger
/bin/sleep 2
"""

MUSL_ARM64_INIT: Final[str] = """#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o mode=1777,size=64m tmpfs /tmp
mkdir -p /tmp/carbyne_full
mount -t tmpfs -o mode=1777,size=64k tmpfs /tmp/carbyne_full
/bin/busybox ip link set lo up 2>/dev/null \\
    || /bin/busybox ifconfig lo 127.0.0.1 up 2>/dev/null || true

if [ -w /proc/sys/debug/exception-trace ]; then
    echo 0 > /proc/sys/debug/exception-trace
fi
echo "ARM64_GUEST kernel=$(uname -r) arch=$(uname -m)"
/opt/carbyne/minimal_entry
[ "$(/opt/carbyne/relocation_probe)" = "relocation_probe ok" ]
[ "$(/opt/carbyne/relocation_model)" = "relocation_model ok" ]
[ "$(/opt/carbyne/startup_and_mem)" = "startup_and_mem ok" ]
[ "$(/opt/carbyne/cpu_and_invariant_suite)" = "cpu_and_invariant_suite ok" ]
[ "$(/opt/carbyne/alloc_suite)" = "alloc_suite ok" ]
[ "$(/opt/carbyne/math_suite)" = "math_suite ok" ]
[ "$(/opt/carbyne/collections_suite)" = "collections_suite ok" ]
[ "$(/opt/carbyne/collections_ext_suite)" = "collections_ext_suite ok" ]
[ "$(/opt/carbyne/hash_suite)" = "hash_suite ok" ]
[ "$(/opt/carbyne/text_suite)" = "text_suite ok" ]
[ "$(/opt/carbyne/encoding_suite)" = "encoding_suite ok" ]
[ "$(/opt/carbyne/compress_suite)" = "compress_suite ok" ]
[ "$(/opt/carbyne/crypto_suite)" = "crypto_suite ok" ]
[ "$(/opt/carbyne/ops_suite)" = "ops_suite ok" ]
[ "$(/opt/carbyne/debug_suite)" = "debug_suite ok" ]
[ "$(/opt/carbyne/cli_suite)" = "cli_suite ok" ]
[ "$(/opt/carbyne/net_suite)" = "net_suite ok" ]
[ "$(/opt/carbyne/dns_suite)" = "dns_suite ok" ]
[ "$(/opt/carbyne/dns_os_suite)" = "dns_os_suite ok" ]
[ "$(/opt/carbyne/tls_suite)" = "tls_suite ok" ]
[ "$(/opt/carbyne/tls_os_suite)" = "tls_os_suite ok" ]
[ "$(/opt/carbyne/http_suite)" = "http_suite ok" ]
[ "$(/opt/carbyne/http_os_suite)" = "http_os_suite ok" ]
[ "$(/opt/carbyne/storage_suite)" = "storage_suite ok" ]
[ "$(/opt/carbyne/storage_os_suite)" = "storage_os_suite ok" ]
[ "$(/opt/carbyne/storage_dst_suite)" = "storage_dst_suite ok" ]
[ "$(/opt/carbyne/storage_dst_os_suite)" = "storage_dst_os_suite ok" ]
[ "$(/opt/carbyne/determinism_suite)" = "determinism_suite ok" ]
[ "$(/opt/carbyne/domain_suite)" = "domain_suite ok" ]
[ "$(/opt/carbyne/io_suite)" = "io_suite ok" ]
[ "$(/opt/carbyne/rt_executor_suite)" = "rt_executor_suite ok" ]
[ "$(/opt/carbyne/sim_suite)" = "sim_suite ok" ]
[ "$(/opt/carbyne/sim_nemesis_gauntlet)" = "sim_nemesis_gauntlet ok (8/8 mutants killed)" ]
[ "$(/opt/carbyne/golden_digests --quick-vm)" = "golden_digests ok" ]
[ "$(/opt/carbyne/rt_conformance_suite)" = "rt_conformance_suite ok (76/76 scenarios)" ]
[ "$(/opt/carbyne/rt_conformance_os_suite)" = "rt_conformance_os_suite ok (76/76 scenarios)" ]
[ "$(/opt/carbyne/uring_torture_suite --quick-vm)" = "uring_torture_suite ok" ]
[ "$(/opt/carbyne/smp_suite)" = "smp_suite ok" ]
[ "$(/opt/carbyne/smp_linux_suite --quick-vm)" = "smp_linux_suite ok" ]
[ "$(/opt/carbyne/process_signal_cli_suite)" = "process_signal_cli_suite ok" ]
[ "$(/opt/carbyne/process_signal_cli_os_suite --quick-vm)" = "process_signal_cli_os_suite ok" ]
[ "$(/opt/carbyne/e2e_flagship_suite --quick-vm)" = "e2e_flagship_suite ok" ]
[ "$(/opt/carbyne/e2e_flagship_os_suite --quick-vm)" = "e2e_flagship_os_suite ok" ]
OUT="$(
    CARBYNE_EXPECT_ENV=arm_vm CARBYNE_PROBE_VAR=arm_vm CARBYNE_REQUIRE_ARG=arm_vm_arg \\
        /opt/carbyne/probe_release --expect-arg arm_vm_arg
)"
[ "$OUT" = "entrypoint_abi_probe ok" ]
[ "$(/opt/carbyne/kernel_edge_runner)" = "kernel_edge_runner ok" ]
[ "$(setuidgid 1000:1000 /opt/carbyne/probe_release)" = "entrypoint_abi_probe ok" ]

if grep -m1 '^Features' /proc/cpuinfo | grep -qw sve; then
    [ "$(/opt/carbyne/kernel_edge_runner_sve)" = "kernel_edge_runner ok" ]
    echo "ARM64_SVE_VERIFIED=1"
fi

echo "CARBYNE_ARM64_VM_PASS"
/bin/busybox usleep 50000 2>/dev/null || sleep 1
echo o > /proc/sysrq-trigger
sleep 2
"""


@dataclass(frozen=True, slots=True)
class QemuEnv:
    cargo: str
    cpio: str
    qemu_user_x86: str
    qemu_user_arm64: str
    qemu_sys_x86: str
    qemu_sys_arm64: str
    busybox_x86: Path
    busybox_arm64: Path
    gnu_bash: Path
    gnu_coreutils_bin: Path
    gnu_closure_info: Path
    kernel_x86_6_1: Path
    kernel_x86_6_6: Path
    kernel_x86_6_12: Path
    kernel_x86_6_18: Path
    kernel_x86_7_3: Path
    kernel_x86_zen: Path
    kernel_arm64_6_12: Path
    kernel_arm64_6_18: Path

    @classmethod
    def from_environ(cls) -> QemuEnv:
        return cls(
            cargo=require_tool("cargo"),
            cpio=require_tool("cpio"),
            qemu_user_x86=require_tool("qemu-x86_64"),
            qemu_user_arm64=require_tool("qemu-aarch64"),
            qemu_sys_x86=require_tool("qemu-system-x86_64"),
            qemu_sys_arm64=require_tool("qemu-system-aarch64"),
            busybox_x86=require_env_path("BUSYBOX_STATIC_X86"),
            busybox_arm64=require_env_path("BUSYBOX_STATIC_ARM64"),
            gnu_bash=require_env_path("GNU_BASH_BIN"),
            gnu_coreutils_bin=require_env_path("GNU_COREUTILS_BIN"),
            gnu_closure_info=require_env_path("GNU_CLOSURE_INFO"),
            kernel_x86_6_1=require_env_path("KERNEL_X86_6_1"),
            kernel_x86_6_6=require_env_path("KERNEL_X86_6_6"),
            kernel_x86_6_12=require_env_path("KERNEL_X86_6_12"),
            kernel_x86_6_18=require_env_path("KERNEL_X86_6_18"),
            kernel_x86_7_3=require_env_path("KERNEL_X86_7_3"),
            kernel_x86_zen=require_env_path("KERNEL_X86_ZEN"),
            kernel_arm64_6_12=require_env_path("KERNEL_ARM64_6_12"),
            kernel_arm64_6_18=require_env_path("KERNEL_ARM64_6_18"),
        )


type QemuGroup = Literal["all", "kernels-os", "x86-tcg-1", "x86-tcg-2", "aarch64"]


@dataclass(frozen=True, slots=True)
class GroupSpec:
    need_x86_release: bool
    need_x86_debug_probe: bool
    need_x86_debug_all: bool
    need_x86_isa_probes: bool
    need_arm64_release: bool
    need_arm64_debug_all: bool
    need_arm64_sve: bool
    verify_elf: bool
    need_pid1_initrd: bool
    need_musl_x86_initrd: bool
    need_gnu_x86_initrd: bool
    need_musl_arm64_initrd: bool


GROUP_SPECS: Final[Mapping[QemuGroup, GroupSpec]] = {
    "all": GroupSpec(
        need_x86_release=True,
        need_x86_debug_probe=False,
        need_x86_debug_all=True,
        need_x86_isa_probes=True,
        need_arm64_release=True,
        need_arm64_debug_all=True,
        need_arm64_sve=True,
        verify_elf=True,
        need_pid1_initrd=True,
        need_musl_x86_initrd=True,
        need_gnu_x86_initrd=True,
        need_musl_arm64_initrd=True,
    ),
    "kernels-os": GroupSpec(
        need_x86_release=True,
        need_x86_debug_probe=True,
        need_x86_debug_all=False,
        need_x86_isa_probes=True,
        need_arm64_release=False,
        need_arm64_debug_all=False,
        need_arm64_sve=False,
        verify_elf=False,
        need_pid1_initrd=True,
        need_musl_x86_initrd=True,
        need_gnu_x86_initrd=True,
        need_musl_arm64_initrd=False,
    ),
    "x86-tcg-1": GroupSpec(
        need_x86_release=True,
        need_x86_debug_probe=True,
        need_x86_debug_all=False,
        need_x86_isa_probes=True,
        need_arm64_release=False,
        need_arm64_debug_all=False,
        need_arm64_sve=False,
        verify_elf=False,
        need_pid1_initrd=False,
        need_musl_x86_initrd=True,
        need_gnu_x86_initrd=False,
        need_musl_arm64_initrd=False,
    ),
    "x86-tcg-2": GroupSpec(
        need_x86_release=True,
        need_x86_debug_probe=True,
        need_x86_debug_all=False,
        need_x86_isa_probes=True,
        need_arm64_release=False,
        need_arm64_debug_all=False,
        need_arm64_sve=False,
        verify_elf=False,
        need_pid1_initrd=False,
        need_musl_x86_initrd=True,
        need_gnu_x86_initrd=False,
        need_musl_arm64_initrd=False,
    ),
    "aarch64": GroupSpec(
        need_x86_release=False,
        need_x86_debug_probe=False,
        need_x86_debug_all=False,
        need_x86_isa_probes=False,
        need_arm64_release=True,
        need_arm64_debug_all=False,
        need_arm64_sve=True,
        verify_elf=False,
        need_pid1_initrd=False,
        need_musl_x86_initrd=False,
        need_gnu_x86_initrd=False,
        need_musl_arm64_initrd=True,
    ),
}


@dataclass(frozen=True, slots=True)
class BuiltBinaries:
    dbg_x86: Mapping[str, Path]
    rel_x86: Mapping[str, Path]
    dbg_arm64: Mapping[str, Path]
    rel_arm64: Mapping[str, Path]
    x86_isa_probes: Mapping[str, Path]
    arm_edge_sve: Path | None


@dataclass(frozen=True, slots=True)
class InitrdSet:
    pid1: Path | None
    musl_x86: Path | None
    gnu_x86: Path | None
    musl_arm64: Path | None


@dataclass(frozen=True, slots=True)
class UserX86Check:
    check_id: int
    label: str
    priority: int


@dataclass(frozen=True, slots=True)
class UserArm64Check:
    check_id: int
    label: str
    priority: int


@dataclass(frozen=True, slots=True)
class BarePid1VmCheck:
    check_id: int
    label: str
    priority: int
    accel: str
    cpu: str
    kernel: Path
    initrd: Path


@dataclass(frozen=True, slots=True)
class X86VmCheck:
    check_id: int
    label: str
    priority: int
    accel: str
    cpu: str
    kernel: Path
    initrd: Path
    cmdline: str
    expect_marker: str
    extra_marker: str | None = None


@dataclass(frozen=True, slots=True)
class Arm64VmCheck:
    check_id: int
    label: str
    priority: int
    cpu: str
    kernel: Path
    initrd: Path
    extra_marker: str | None = None


type MatrixCheck = UserX86Check | UserArm64Check | BarePid1VmCheck | X86VmCheck | Arm64VmCheck


@dataclass(frozen=True, slots=True)
class CheckOutcome:
    check_id: int
    label: str
    ok: bool
    details: str = ""


def _log_step(message: str) -> None:
    print(f"\n==> {message}", flush=True)


def _copy_executable(src: Path, dst: Path) -> None:
    shutil.copyfile(src, dst)
    dst.chmod(0o755)


def _write_executable_script(dst: Path, content: str) -> None:
    dst.write_text(content, encoding="utf-8")
    dst.chmod(0o755)


def _force_rmtree(root: Path) -> None:
    if not root.exists():
        return

    for dirpath_str, dirnames, filenames in os.walk(root, followlinks=False):
        dirpath = Path(dirpath_str)
        if not dirpath.is_symlink():
            dirpath.chmod(0o700)

        for dname in dirnames:
            sub = dirpath / dname
            if not sub.is_symlink():
                sub.chmod(0o700)

        for fname in filenames:
            fpath = dirpath / fname
            if not fpath.is_symlink():
                fpath.chmod(0o600)

    shutil.rmtree(root, ignore_errors=True)


@dataclass(frozen=True, slots=True)
class IsaBuildSpec:
    target_dir: Path
    rustflags: str
    target_triple: str
    package: str
    test_name: str
    dest_path: Path


def _build_single_isa_binary(cargo: str, spec: IsaBuildSpec) -> Path:
    out = run_cmd(
        [
            cargo,
            "build",
            "--offline",
            "--locked",
            "--release",
            "--target",
            spec.target_triple,
            "-p",
            spec.package,
            "--test",
            spec.test_name,
            "--message-format=json",
        ],
        env={
            "CARGO_TARGET_DIR": str(spec.target_dir),
            "RUSTFLAGS": spec.rustflags,
        },
    ).stdout

    bins = parse_cargo_binaries(out, target_triple=spec.target_triple)
    built = require_binary(
        bins, spec.test_name, context=f"{spec.target_triple} ({spec.target_dir.name})"
    )

    _copy_executable(built, spec.dest_path)
    return spec.dest_path


def _describe_build_targets(spec: GroupSpec) -> str:
    parts: list[str] = []
    if spec.need_x86_release:
        parts.append("x86_64 (debug + release)" if spec.need_x86_debug_all else "x86_64 (release)")

    if spec.need_arm64_release:
        if spec.need_arm64_debug_all:
            parts.append("aarch64 (debug + release + SVE)")
        elif spec.need_arm64_sve:
            parts.append("aarch64 (release + SVE)")
        else:
            parts.append("aarch64 (release)")

    if spec.need_x86_isa_probes:
        parts.append("ISA-level probes")

    return ", ".join(parts)


def _build_baseline_targets(qenv: QemuEnv, spec: GroupSpec) -> tuple[str, str]:
    dbg_targets: list[str] = []
    if spec.need_x86_debug_all:
        dbg_targets.extend(("--target", X86_TARGET))

    if spec.need_arm64_debug_all:
        dbg_targets.extend(("--target", ARM64_TARGET))

    rel_targets: list[str] = []
    if spec.need_x86_release:
        rel_targets.extend(("--target", X86_TARGET))

    if spec.need_arm64_release:
        rel_targets.extend(("--target", ARM64_TARGET))

    dbg_out = ""
    if dbg_targets:
        dbg_out = run_cmd(
            [
                qenv.cargo,
                "build",
                "--workspace",
                "--offline",
                "--locked",
                *dbg_targets,
                "--tests",
                "--message-format=json",
            ]
        ).stdout
    elif spec.need_x86_debug_probe:
        dbg_out = run_cmd(
            [
                qenv.cargo,
                "build",
                "--offline",
                "--locked",
                "--target",
                X86_TARGET,
                "-p",
                "carbyne-sys",
                "--test",
                "entrypoint_abi_probe",
                "--message-format=json",
            ]
        ).stdout

    rel_out = ""
    if rel_targets:
        rel_out = run_cmd(
            [
                qenv.cargo,
                "build",
                "--release",
                "--workspace",
                "--offline",
                "--locked",
                *rel_targets,
                "--tests",
                "--message-format=json",
            ]
        ).stdout

    return dbg_out, rel_out


def _build_all_binaries(qenv: QemuEnv, work_dir: Path, spec: GroupSpec) -> BuiltBinaries:
    _log_step(f"Building {_describe_build_targets(spec)}")

    x86_specs = (
        {
            lvl: IsaBuildSpec(
                target_dir=REPO_ROOT / "target" / f"isa-x86-{lvl}",
                rustflags=f"{BASE_RUSTFLAGS} -C target-cpu=x86-64-{lvl}",
                target_triple=X86_TARGET,
                package="carbyne-sys",
                test_name="entrypoint_abi_probe",
                dest_path=work_dir / f"probe-x86-64-{lvl}",
            )
            for lvl in X86_ISA_LEVELS
        }
        if spec.need_x86_isa_probes
        else {}
    )

    arm_sve_spec = (
        IsaBuildSpec(
            target_dir=REPO_ROOT / "target" / "isa-arm-sve",
            rustflags=f"{BASE_RUSTFLAGS} -C target-cpu=neoverse-v1 -C target-feature=+sve",
            target_triple=ARM64_TARGET,
            package="carbyne",
            test_name="kernel_edge_runner",
            dest_path=work_dir / "kernel_edge_runner_sve",
        )
        if spec.need_arm64_sve
        else None
    )

    warm_isa_cache = (arm_sve_spec is not None and arm_sve_spec.target_dir.is_dir()) or any(
        s.target_dir.is_dir() for s in x86_specs.values()
    )

    if warm_isa_cache:
        dbg_out, rel_out = _build_baseline_targets(qenv, spec)
        isa_probes = {lvl: _build_single_isa_binary(qenv.cargo, s) for lvl, s in x86_specs.items()}
        arm_sve = (
            _build_single_isa_binary(qenv.cargo, arm_sve_spec) if arm_sve_spec is not None else None
        )
    else:
        with ThreadPoolExecutor(max_workers=5) as pool:
            base_fut = pool.submit(_build_baseline_targets, qenv, spec)
            x86_futs = {
                lvl: pool.submit(_build_single_isa_binary, qenv.cargo, s)
                for lvl, s in x86_specs.items()
            }

            arm_sve_fut: Future[Path] | None = (
                pool.submit(_build_single_isa_binary, qenv.cargo, arm_sve_spec)
                if arm_sve_spec is not None
                else None
            )

            dbg_out, rel_out = base_fut.result()
            isa_probes = {lvl: fut.result() for lvl, fut in x86_futs.items()}
            arm_sve = arm_sve_fut.result() if arm_sve_fut is not None else None

    return BuiltBinaries(
        dbg_x86=parse_cargo_binaries(dbg_out, target_triple=X86_TARGET)
        if (spec.need_x86_debug_all or spec.need_x86_debug_probe)
        else {},
        rel_x86=parse_cargo_binaries(rel_out, target_triple=X86_TARGET)
        if spec.need_x86_release
        else {},
        dbg_arm64=parse_cargo_binaries(dbg_out, target_triple=ARM64_TARGET)
        if spec.need_arm64_debug_all
        else {},
        rel_arm64=parse_cargo_binaries(rel_out, target_triple=ARM64_TARGET)
        if spec.need_arm64_release
        else {},
        x86_isa_probes=isa_probes,
        arm_edge_sve=arm_sve,
    )


def _pack_cpio_newc(cpio_bin: str, rootfs_dir: Path, output_cpio: Path) -> None:
    entries: list[str] = ["."]
    for dirpath_str, dirnames, filenames in os.walk(rootfs_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        rel_dir = Path(dirpath_str).relative_to(rootfs_dir)
        prefix = "." if rel_dir == Path() else f"./{rel_dir.as_posix()}"
        entries.extend(f"{prefix}/{name}" for name in (*dirnames, *filenames))

    payload = ("\0".join(entries) + "\0").encode("utf-8")
    with output_cpio.open("wb") as out_file:
        proc = subprocess.run(
            [cpio_bin, "--null", "-o", "-H", "newc", "--quiet"],
            cwd=rootfs_dir,
            input=payload,
            stdout=out_file,
            stderr=subprocess.PIPE,
            check=False,
        )

    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ScriptError(f"cpio archive creation failed for {output_cpio}: {err}")


def _build_pid1_initrd(qenv: QemuEnv, bins: BuiltBinaries, work_dir: Path) -> Path:
    rootfs = work_dir / "rootfs-pid1"
    (rootfs / "dev").mkdir(parents=True)
    _copy_executable(
        require_binary(bins.rel_x86, "entrypoint_abi_probe", context="x86_64 release"),
        rootfs / "init",
    )

    out_cpio = work_dir / "initrd-pid1.cpio"
    _pack_cpio_newc(qenv.cpio, rootfs, out_cpio)
    return out_cpio


def _build_musl_x86_initrd(qenv: QemuEnv, bins: BuiltBinaries, work_dir: Path) -> Path:
    rootfs = work_dir / "rootfs-musl"
    for sub in ("bin", "dev", "etc", "proc", "sys", "tmp", "opt/carbyne"):
        (rootfs / sub).mkdir(parents=True, exist_ok=True)

    _copy_executable(qenv.busybox_x86, rootfs / "bin" / "busybox")
    for applet in (
        "sh",
        "mount",
        "uname",
        "grep",
        "cut",
        "cat",
        "xargs",
        "setuidgid",
        "env",
        "echo",
        "sleep",
        "mkdir",
        "ip",
        "ifconfig",
    ):
        (rootfs / "bin" / applet).symlink_to("busybox")

    (rootfs / "etc" / "passwd").write_text(GUEST_USERS, encoding="utf-8")
    (rootfs / "etc" / "group").write_text(GUEST_GROUPS, encoding="utf-8")

    carbyne_dir = rootfs / "opt" / "carbyne"
    _copy_executable(
        require_binary(bins.dbg_x86, "entrypoint_abi_probe", context="x86_64 debug"),
        carbyne_dir / "probe_debug",
    )

    _copy_executable(
        require_binary(bins.rel_x86, "entrypoint_abi_probe", context="x86_64 release"),
        carbyne_dir / "probe_release",
    )

    for suite in (
        "kernel_edge_runner",
        "minimal_entry",
        "relocation_probe",
        "relocation_model",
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
        "dns_suite",
        "dns_os_suite",
        "tls_suite",
        "tls_os_suite",
        "http_suite",
        "http_os_suite",
        "storage_suite",
        "storage_os_suite",
        "storage_dst_suite",
        "storage_dst_os_suite",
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
        "process_signal_cli_suite",
        "process_signal_cli_os_suite",
        "e2e_flagship_suite",
        "e2e_flagship_os_suite",
    ):
        _copy_executable(
            require_binary(bins.rel_x86, suite, context="x86_64 release"),
            carbyne_dir / suite,
        )

    for lvl in X86_ISA_LEVELS:
        _copy_executable(bins.x86_isa_probes[lvl], carbyne_dir / f"probe_{lvl}")

    _write_executable_script(rootfs / "init", MUSL_X86_INIT)
    out_cpio = work_dir / "initrd-musl-x86.cpio"
    _pack_cpio_newc(qenv.cpio, rootfs, out_cpio)
    return out_cpio


def _copy_nix_closure(closure_info: Path, rootfs: Path) -> None:
    store_paths = (closure_info / "store-paths").read_text(encoding="utf-8")
    for line in store_paths.splitlines():
        store_str = line.strip()
        if not store_str:
            continue

        src_pkg = Path(store_str)
        dst_pkg = rootfs / "nix" / "store" / src_pkg.name
        dst_pkg.mkdir(parents=True, exist_ok=True)

        for sub_name in ("bin", "sbin", "lib", "lib64", "libexec", "etc"):
            src_sub = src_pkg / sub_name
            dst_sub = dst_pkg / sub_name
            if src_sub.is_symlink():
                dst_sub.symlink_to(src_sub.readlink())
            elif src_sub.is_dir():
                shutil.copytree(src_sub, dst_sub, symlinks=True, dirs_exist_ok=True)
            elif src_sub.exists():
                shutil.copy2(src_sub, dst_sub, follow_symlinks=False)


def _build_gnu_x86_initrd(qenv: QemuEnv, bins: BuiltBinaries, work_dir: Path) -> Path:
    rootfs = work_dir / "rootfs-gnu"
    for sub in ("bin", "dev", "etc", "proc", "sys", "tmp", "nix/store", "opt/carbyne"):
        (rootfs / sub).mkdir(parents=True, exist_ok=True)

    _copy_nix_closure(qenv.gnu_closure_info, rootfs)

    (rootfs / "bin" / "bash").symlink_to(qenv.gnu_bash)
    (rootfs / "bin" / "sh").symlink_to(qenv.gnu_bash)
    for tool in (
        "uname",
        "cat",
        "grep",
        "cut",
        "tr",
        "head",
        "env",
        "chmod",
        "chroot",
        "sleep",
        "echo",
    ):
        tool_path = qenv.gnu_coreutils_bin / tool
        if tool_path.is_file() and os.access(tool_path, os.X_OK):
            (rootfs / "bin" / tool).symlink_to(tool_path)

    _copy_executable(qenv.busybox_x86, rootfs / "bin" / "busybox")
    carbyne_dir = rootfs / "opt" / "carbyne"
    _copy_executable(
        require_binary(bins.rel_x86, "entrypoint_abi_probe", context="x86_64 release"),
        carbyne_dir / "probe_release",
    )

    for suite in (
        "kernel_edge_runner",
        "relocation_probe",
        "relocation_model",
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
        "dns_suite",
        "dns_os_suite",
        "tls_suite",
        "tls_os_suite",
        "http_suite",
        "http_os_suite",
        "storage_suite",
        "storage_os_suite",
        "storage_dst_suite",
        "storage_dst_os_suite",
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
        "process_signal_cli_suite",
        "process_signal_cli_os_suite",
        "e2e_flagship_suite",
        "e2e_flagship_os_suite",
    ):
        _copy_executable(
            require_binary(bins.rel_x86, suite, context="x86_64 release"),
            carbyne_dir / suite,
        )

    _write_executable_script(rootfs / "init", GNU_X86_INIT)
    out_cpio = work_dir / "initrd-gnu-x86.cpio"
    _pack_cpio_newc(qenv.cpio, rootfs, out_cpio)
    return out_cpio


def _build_musl_arm64_initrd(qenv: QemuEnv, bins: BuiltBinaries, work_dir: Path) -> Path:
    rootfs = work_dir / "rootfs-arm64"
    for sub in ("bin", "dev", "etc", "proc", "sys", "tmp", "opt/carbyne"):
        (rootfs / sub).mkdir(parents=True, exist_ok=True)

    _copy_executable(qenv.busybox_arm64, rootfs / "bin" / "busybox")
    for applet in ("sh", "mount", "uname", "grep", "setuidgid", "sleep", "mkdir", "ip", "ifconfig"):
        (rootfs / "bin" / applet).symlink_to("busybox")

    (rootfs / "etc" / "passwd").write_text(GUEST_USERS, encoding="utf-8")
    (rootfs / "etc" / "group").write_text(GUEST_GROUPS, encoding="utf-8")

    carbyne_dir = rootfs / "opt" / "carbyne"
    _copy_executable(
        require_binary(bins.rel_arm64, "entrypoint_abi_probe", context="aarch64 release"),
        carbyne_dir / "probe_release",
    )

    if bins.arm_edge_sve is None:
        raise ScriptError("missing aarch64 SVE binary for musl_arm64 initrd")

    _copy_executable(bins.arm_edge_sve, carbyne_dir / "kernel_edge_runner_sve")
    for suite in (
        "kernel_edge_runner",
        "minimal_entry",
        "relocation_probe",
        "relocation_model",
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
        "dns_suite",
        "dns_os_suite",
        "tls_suite",
        "tls_os_suite",
        "http_suite",
        "http_os_suite",
        "storage_suite",
        "storage_os_suite",
        "storage_dst_suite",
        "storage_dst_os_suite",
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
        "process_signal_cli_suite",
        "process_signal_cli_os_suite",
        "e2e_flagship_suite",
        "e2e_flagship_os_suite",
    ):
        _copy_executable(
            require_binary(bins.rel_arm64, suite, context="aarch64 release"),
            carbyne_dir / suite,
        )

    _write_executable_script(rootfs / "init", MUSL_ARM64_INIT)
    out_cpio = work_dir / "initrd-musl-arm64.cpio"
    _pack_cpio_newc(qenv.cpio, rootfs, out_cpio)
    return out_cpio


def _build_all_initrds(
    qenv: QemuEnv,
    bins: BuiltBinaries,
    work_dir: Path,
    spec: GroupSpec,
) -> InitrdSet:
    with ThreadPoolExecutor(max_workers=4) as pool:
        pid1_fut: Future[Path] | None = (
            pool.submit(_build_pid1_initrd, qenv, bins, work_dir) if spec.need_pid1_initrd else None
        )

        musl_x86_fut: Future[Path] | None = (
            pool.submit(_build_musl_x86_initrd, qenv, bins, work_dir)
            if spec.need_musl_x86_initrd
            else None
        )

        gnu_x86_fut: Future[Path] | None = (
            pool.submit(_build_gnu_x86_initrd, qenv, bins, work_dir)
            if spec.need_gnu_x86_initrd
            else None
        )

        musl_arm64_fut: Future[Path] | None = (
            pool.submit(_build_musl_arm64_initrd, qenv, bins, work_dir)
            if spec.need_musl_arm64_initrd
            else None
        )

        return InitrdSet(
            pid1=pid1_fut.result() if pid1_fut is not None else None,
            musl_x86=musl_x86_fut.result() if musl_x86_fut is not None else None,
            gnu_x86=gnu_x86_fut.result() if gnu_x86_fut is not None else None,
            musl_arm64=musl_arm64_fut.result() if musl_arm64_fut is not None else None,
        )


def _format_vm_failure(label: str, qemu_stderr: str, serial_log: str) -> str:
    tail = "\n".join(serial_log.splitlines()[-SERIAL_TAIL_LINES:])
    parts = [f"FAILED VM [{label}]"]
    if qemu_stderr.strip():
        parts.append(f"--- qemu stderr ---\n{qemu_stderr.strip()}")

    if tail.strip():
        parts.append(f"--- serial log tail ---\n{tail.strip()}")

    return "\n".join(parts)


def _invoke_qemu_vm(
    cmd: Sequence[str],
    serial_log_path: Path,
    timeout_sec: float,
) -> tuple[bool, str, str]:
    timed_out = False
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=REPO_ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )

        qemu_err = "\n".join(p for p in (proc.stdout.strip(), proc.stderr.strip()) if p)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_err = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )

        qemu_err = f"QEMU timed out after {timeout_sec}s\n{raw_err}".strip()

    serial_text = (
        serial_log_path.read_text(encoding="utf-8", errors="replace")
        if serial_log_path.is_file()
        else ""
    )

    return timed_out, qemu_err, serial_text


def _run_user_x86_check(
    qenv: QemuEnv,
    bins: BuiltBinaries,
    check: UserX86Check,
) -> CheckOutcome:
    probe = require_binary(bins.rel_x86, "entrypoint_abi_probe", context="x86_64 release")
    cpu_suite = require_binary(bins.rel_x86, "cpu_and_invariant_suite", context="x86_64 release")
    crypto_suite = require_binary(bins.rel_x86, "crypto_suite", context="x86_64 release")

    env = {
        "CARBYNE_EXPECT_ENV": "u_ok",
        "CARBYNE_PROBE_VAR": "u_ok",
        "CARBYNE_REQUIRE_ARG": "arg_ok",
    }

    def run_cpu(cpu: str) -> None:
        out = run_cmd(
            [
                qenv.qemu_user_x86,
                "-cpu",
                cpu,
                "-B",
                "0x10000000",
                str(probe),
                "--expect-arg",
                "arg_ok",
            ],
            env=env,
        ).stdout.strip()

        if out != "entrypoint_abi_probe ok":
            raise ScriptError(f"qemu-x86_64 ({cpu}) unexpected output: {out!r}")

        cpu_out = run_cmd(
            [qenv.qemu_user_x86, "-cpu", cpu, "-B", "0x10000000", str(cpu_suite)],
        ).stdout.strip()

        if cpu_out != "cpu_and_invariant_suite ok":
            raise ScriptError(f"qemu-x86_64 ({cpu}) cpu_and_invariant_suite failed: {cpu_out!r}")

        crypto_out = run_cmd(
            [qenv.qemu_user_x86, "-cpu", cpu, "-B", "0x10000000", str(crypto_suite)],
        ).stdout.strip()

        if crypto_out != "crypto_suite ok":
            raise ScriptError(f"qemu-x86_64 ({cpu}) crypto_suite failed: {crypto_out!r}")

    try:
        with ThreadPoolExecutor(max_workers=USER_SUBPOOL_WORKERS) as pool:
            for fut in [pool.submit(run_cpu, cpu) for cpu in X86_USER_CPUS]:
                fut.result()
    except ScriptError as err:
        return CheckOutcome(check_id=check.check_id, label=check.label, ok=False, details=str(err))

    return CheckOutcome(check_id=check.check_id, label=check.label, ok=True)


def _run_user_arm64_check(
    qenv: QemuEnv,
    bins: BuiltBinaries,
    check: UserArm64Check,
) -> CheckOutcome:
    probe = require_binary(bins.rel_arm64, "entrypoint_abi_probe", context="aarch64 release")
    minimal = require_binary(bins.rel_arm64, "minimal_entry", context="aarch64 release")
    enosys_suites = (
        (
            require_binary(bins.rel_arm64, "uring_torture_suite", context="aarch64 release"),
            "uring_torture_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "rt_conformance_os_suite", context="aarch64 release"),
            "rt_conformance_os_suite ok (76/76 scenarios)",
        ),
        (
            require_binary(bins.rel_arm64, "smp_linux_suite", context="aarch64 release"),
            "smp_linux_suite ok",
        ),
        (
            require_binary(
                bins.rel_arm64, "process_signal_cli_os_suite", context="aarch64 release"
            ),
            "process_signal_cli_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "e2e_flagship_suite", context="aarch64 release"),
            "e2e_flagship_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "e2e_flagship_os_suite", context="aarch64 release"),
            "e2e_flagship_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "io_suite", context="aarch64 release"),
            "io_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "dns_os_suite", context="aarch64 release"),
            "dns_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "tls_os_suite", context="aarch64 release"),
            "tls_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "http_os_suite", context="aarch64 release"),
            "http_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "storage_os_suite", context="aarch64 release"),
            "storage_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "storage_dst_os_suite", context="aarch64 release"),
            "storage_dst_os_suite ok",
        ),
        (
            require_binary(bins.rel_arm64, "golden_digests", context="aarch64 release"),
            "golden_digests ok",
        ),
    )

    expected_suites = (
        *(
            (
                require_binary(bins.rel_arm64, name, context="aarch64 release"),
                f"{name} ok",
            )
            for name in (
                "relocation_probe",
                "relocation_model",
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
                "dns_suite",
                "tls_suite",
                "http_suite",
                "storage_suite",
                "storage_dst_suite",
                "determinism_suite",
                "domain_suite",
                "rt_executor_suite",
                "smp_suite",
                "process_signal_cli_suite",
                "sim_suite",
            )
        ),
        (
            require_binary(bins.rel_arm64, "rt_conformance_suite", context="aarch64 release"),
            "rt_conformance_suite ok (76/76 scenarios)",
        ),
        (
            require_binary(bins.rel_arm64, "sim_nemesis_gauntlet", context="aarch64 release"),
            "sim_nemesis_gauntlet ok (8/8 mutants killed)",
        ),
    )

    probe_env = {
        "CARBYNE_EXPECT_ENV": "arm_ok",
        "CARBYNE_PROBE_VAR": "arm_ok",
        "CARBYNE_REQUIRE_ARG": "arm_arg",
    }

    def run_cpu(cpu: str) -> None:
        probe_out = run_cmd(
            [qenv.qemu_user_arm64, "-cpu", cpu, str(probe), "--expect-arg", "arm_arg"],
            env=probe_env,
        ).stdout.strip()

        if probe_out != "entrypoint_abi_probe ok":
            raise ScriptError(f"qemu-aarch64 ({cpu}) probe output mismatch: {probe_out!r}")

        for suite_bin, expected in expected_suites:
            out = run_cmd([qenv.qemu_user_arm64, "-cpu", cpu, str(suite_bin)]).stdout.strip()
            if out != expected:
                raise ScriptError(f"qemu-aarch64 ({cpu}) {suite_bin.name} mismatch: {out!r}")

        for suite_bin, expected in enosys_suites:
            out = run_cmd(
                [qenv.qemu_user_arm64, "-cpu", cpu, str(suite_bin), "--allow-enosys"]
            ).stdout.strip()

            if out != expected:
                raise ScriptError(f"qemu-aarch64 ({cpu}) {suite_bin.name} mismatch: {out!r}")

        run_cmd([qenv.qemu_user_arm64, "-cpu", cpu, str(minimal)])

    try:
        with ThreadPoolExecutor(max_workers=USER_SUBPOOL_WORKERS) as pool:
            for fut in [pool.submit(run_cpu, cpu) for cpu in ARM64_USER_CPUS]:
                fut.result()
    except ScriptError as err:
        return CheckOutcome(check_id=check.check_id, label=check.label, ok=False, details=str(err))

    return CheckOutcome(check_id=check.check_id, label=check.label, ok=True)


def _run_pid1_vm_check(
    qenv: QemuEnv,
    work_dir: Path,
    check: BarePid1VmCheck,
) -> CheckOutcome:
    serial_log = work_dir / f"vm-{check.check_id}.log"
    cmd = [
        qenv.qemu_sys_x86,
        "-accel",
        check.accel,
        "-cpu",
        check.cpu,
        "-m",
        "256M",
        "-vga",
        "none",
        "-nic",
        "none",
        "-display",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-no-reboot",
        "-kernel",
        str(check.kernel),
        "-initrd",
        str(check.initrd),
        "-append",
        "console=ttyS0 quiet panic=-1 rdinit=/init",
    ]

    timed_out, qemu_err, serial_text = _invoke_qemu_vm(cmd, serial_log, PID1_TIMEOUT_SEC)
    ok = (
        not timed_out
        and "entrypoint_abi_probe ok" in serial_text
        and "exitcode=0x00000000" in serial_text
    )

    details = "" if ok else _format_vm_failure(check.label, qemu_err, serial_text)
    return CheckOutcome(check_id=check.check_id, label=check.label, ok=ok, details=details)


def _run_x86_vm_check(
    qenv: QemuEnv,
    work_dir: Path,
    check: X86VmCheck,
) -> CheckOutcome:
    serial_log = work_dir / f"vm-{check.check_id}.log"
    extra_kargs = "pci=off i8042.noaux i8042.nokbd " if check.accel == "tcg" else ""
    host_cpus = os.cpu_count() or 2
    smp_cpus = str(max(2, min(8, host_cpus))) if check.accel == "kvm" else "1"
    mem_mb = "768M" if check.accel == "kvm" else "512M"

    cmd = [
        qenv.qemu_sys_x86,
        "-accel",
        check.accel,
        "-cpu",
        check.cpu,
        "-m",
        mem_mb,
        "-smp",
        smp_cpus,
        "-vga",
        "none",
        "-nic",
        "none",
        "-display",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-no-reboot",
        "-kernel",
        str(check.kernel),
        "-initrd",
        str(check.initrd),
        "-append",
        f"console=ttyS0 quiet panic=-1 {extra_kargs}{check.cmdline}",
    ]

    timed_out, qemu_err, serial_text = _invoke_qemu_vm(cmd, serial_log, X86_VM_TIMEOUT_SEC)
    ok = (
        not timed_out
        and check.expect_marker in serial_text
        and (check.extra_marker is None or check.extra_marker in serial_text)
        and X86_KERNEL_FAULT_RE.search(serial_text) is None
    )

    details = "" if ok else _format_vm_failure(check.label, qemu_err, serial_text)
    return CheckOutcome(check_id=check.check_id, label=check.label, ok=ok, details=details)


def _run_arm64_vm_check(
    qenv: QemuEnv,
    work_dir: Path,
    check: Arm64VmCheck,
) -> CheckOutcome:
    serial_log = work_dir / f"vm-{check.check_id}.log"
    cmd = [
        qenv.qemu_sys_arm64,
        "-machine",
        "virt",
        "-accel",
        "tcg,thread=multi",
        "-cpu",
        check.cpu,
        "-m",
        "768M",
        "-smp",
        "8",
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-no-reboot",
        "-kernel",
        str(check.kernel),
        "-initrd",
        str(check.initrd),
        "-append",
        "console=ttyAMA0 quiet panic=-1 nokaslr rdinit=/init",
    ]

    timed_out, qemu_err, serial_text = _invoke_qemu_vm(cmd, serial_log, ARM64_VM_TIMEOUT_SEC)
    ok = (
        not timed_out
        and "CARBYNE_ARM64_VM_PASS" in serial_text
        and (check.extra_marker is None or check.extra_marker in serial_text)
        and ARM64_KERNEL_FAULT_RE.search(serial_text) is None
    )

    details = "" if ok else _format_vm_failure(check.label, qemu_err, serial_text)
    return CheckOutcome(check_id=check.check_id, label=check.label, ok=ok, details=details)


def _execute_check(
    qenv: QemuEnv,
    bins: BuiltBinaries,
    work_dir: Path,
    check: MatrixCheck,
) -> CheckOutcome:
    match check:
        case UserX86Check():
            return _run_user_x86_check(qenv, bins, check)
        case UserArm64Check():
            return _run_user_arm64_check(qenv, bins, check)
        case BarePid1VmCheck():
            return _run_pid1_vm_check(qenv, work_dir, check)
        case X86VmCheck():
            return _run_x86_vm_check(qenv, work_dir, check)
        case Arm64VmCheck():
            return _run_arm64_vm_check(qenv, work_dir, check)


def _host_has_avx512f() -> bool:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return False

    for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("flags"):
            _, _, flags = line.partition(":")
            return "avx512f" in flags.split()

    return False


def _require_initrd(path: Path | None, name: str) -> Path:
    if path is None:
        raise ScriptError(f"missing {name} initrd")

    return path


def _build_kernels_os_checks(
    qenv: QemuEnv,
    initrds: InitrdSet,
    *,
    has_kvm: bool,
    fast_accel: str,
    fast_cpu: str,
) -> list[MatrixCheck]:
    pid1_initrd = _require_initrd(initrds.pid1, "pid1")
    musl_x86_initrd = _require_initrd(initrds.musl_x86, "musl_x86")
    gnu_x86_initrd = _require_initrd(initrds.gnu_x86, "gnu_x86")

    checks: list[MatrixCheck] = [
        UserX86Check(
            check_id=2,
            label="qemu-x86_64 user-mode across 9 CPU models with shifted guest base",
            priority=40,
        ),
        BarePid1VmCheck(
            check_id=4,
            label="Bare Linux kernel PID-1 (/init) exited cleanly with exitcode=0x00000000",
            priority=38,
            accel=fast_accel,
            cpu=fast_cpu,
            kernel=qenv.kernel_x86_6_18,
            initrd=pid1_initrd,
        ),
    ]

    kernel_matrix: tuple[tuple[int, str, Path], ...] = (
        (5, "Kernel Linux 6.1 LTS (Musl/BusyBox OS, root + UID 1000)", qenv.kernel_x86_6_1),
        (6, "Kernel Linux 6.6 LTS (Musl/BusyBox OS, root + UID 1000)", qenv.kernel_x86_6_6),
        (7, "Kernel Linux 6.12 LTS (Musl/BusyBox OS, root + UID 1000)", qenv.kernel_x86_6_12),
        (8, "Kernel Linux 6.18 LTS (Musl/BusyBox OS, root + UID 1000)", qenv.kernel_x86_6_18),
        (9, "Kernel Linux 7.3 Stable (Musl/BusyBox OS, root + UID 1000)", qenv.kernel_x86_7_3),
        (10, "Kernel Linux 7.3 Zen (Musl/BusyBox OS, root + UID 1000)", qenv.kernel_x86_zen),
    )

    for cid, label, kernel in kernel_matrix:
        checks.append(
            X86VmCheck(
                check_id=cid,
                label=label,
                priority=30,
                accel=fast_accel,
                cpu=fast_cpu,
                kernel=kernel,
                initrd=musl_x86_initrd,
                cmdline=(
                    "nokaslr carbyne_full_uring=1 rdinit=/init"
                    if has_kvm
                    else "nokaslr rdinit=/init"
                ),
                expect_marker="CARBYNE_VM_PASS",
            )
        )

    checks.extend(
        (
            X86VmCheck(
                check_id=11,
                label=(
                    "Hardened Kernel Profile (PTI + KASLR + vsyscall=none "
                    "+ ia32_emulation=0 + ibt=on + mmap_min_addr=65536)"
                ),
                priority=28,
                accel=fast_accel,
                cpu=fast_cpu,
                kernel=qenv.kernel_x86_7_3,
                initrd=musl_x86_initrd,
                cmdline=(
                    "kaslr pti=on vsyscall=none ia32_emulation=0 "
                    "randomize_kstack_offset=on page_alloc.shuffle=1 ibt=on rdinit=/init"
                ),
                expect_marker="CARBYNE_VM_PASS",
            ),
            X86VmCheck(
                check_id=12,
                label=(
                    "GNU/glibc Multi-User OS Userland "
                    "(bash + coreutils + chroot UID 1000 on Linux 6.12 LTS)"
                ),
                priority=25,
                accel=fast_accel,
                cpu=fast_cpu,
                kernel=qenv.kernel_x86_6_12,
                initrd=gnu_x86_initrd,
                cmdline="rdinit=/init",
                expect_marker="CARBYNE_GNU_OS_PASS",
            ),
            X86VmCheck(
                check_id=13,
                label=(
                    "GNU/glibc Multi-User OS Userland "
                    "(bash + coreutils + chroot UID 1000 on Linux 7.3)"
                ),
                priority=26,
                accel=fast_accel,
                cpu=fast_cpu,
                kernel=qenv.kernel_x86_7_3,
                initrd=gnu_x86_initrd,
                cmdline="rdinit=/init",
                expect_marker="CARBYNE_GNU_OS_PASS",
            ),
        )
    )

    if has_kvm:
        if _host_has_avx512f():
            kvm_label = (
                "x86_64 CPU [KVM Hardware]: Host physical CPU "
                "(-accel kvm -cpu host + AVX-512 x86-64-v4)"
            )

            kvm_extra: str | None = "AVX512_EXECUTED=1"
        else:
            kvm_label = "x86_64 CPU [KVM Hardware]: Host physical CPU (-accel kvm -cpu host)"
            kvm_extra = None

        checks.append(
            X86VmCheck(
                check_id=31,
                label=kvm_label,
                priority=35,
                accel="kvm",
                cpu="host",
                kernel=qenv.kernel_x86_7_3,
                initrd=musl_x86_initrd,
                cmdline="carbyne_isa=v4 rdinit=/init",
                expect_marker="CARBYNE_VM_PASS",
                extra_marker=kvm_extra,
            )
        )

    return checks


def _build_x86_tcg_checks(
    qenv: QemuEnv,
    initrds: InitrdSet,
    group: QemuGroup,
) -> list[MatrixCheck]:
    musl_x86_initrd = _require_initrd(initrds.musl_x86, "musl_x86")
    tcg_x86_specs: tuple[tuple[int, str, str, Path, str, str | None], ...] = (
        (
            14,
            "x86_64 CPU [TCG]: AMD Opteron_G1 (2003 K8 baseline x86-64-v1)",
            "Opteron_G1",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl rdinit=/init",
            None,
        ),
        (
            15,
            "x86_64 CPU [TCG]: Intel Conroe (2006 Core 2 EM64T x86-64-v1)",
            "Conroe",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl rdinit=/init",
            None,
        ),
        (
            16,
            "x86_64 CPU [TCG]: Intel Nehalem (2008 x86-64-v2 + target-cpu=x86-64-v2)",
            "Nehalem",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl carbyne_isa=v2 rdinit=/init",
            None,
        ),
        (
            17,
            "x86_64 CPU [TCG]: Intel SandyBridge (2011 AVX1)",
            "SandyBridge",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl carbyne_isa=v2 rdinit=/init",
            None,
        ),
        (
            18,
            "x86_64 CPU [TCG]: Intel Haswell (2013 x86-64-v3 AVX2/BMI2 + target-cpu=x86-64-v3)",
            "Haswell",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl carbyne_isa=v3 rdinit=/init",
            None,
        ),
        (
            19,
            "x86_64 CPU [TCG]: Intel Skylake-Server (2017 Xeon)",
            "Skylake-Server",
            qenv.kernel_x86_6_18,
            "nokaslr no5lvl carbyne_isa=v4 rdinit=/init",
            None,
        ),
        (
            20,
            "x86_64 CPU [TCG]: Intel Icelake-Server (5-level paging LA57 57-bit VA)",
            "Icelake-Server,+la57",
            qenv.kernel_x86_6_18,
            "nokaslr carbyne_expect_la57=1 carbyne_isa=v4 rdinit=/init",
            "LA57_VERIFIED=1",
        ),
        (
            21,
            "x86_64 CPU [TCG]: Intel SapphireRapids (Intel CET IBT+SHSTK + LA57)",
            "SapphireRapids,+la57",
            qenv.kernel_x86_7_3,
            "nokaslr ibt=on carbyne_expect_la57=1 carbyne_isa=v4 rdinit=/init",
            "LA57_VERIFIED=1",
        ),
        (
            22,
            "x86_64 CPU [TCG]: Intel GraniteRapids (Xeon 6)",
            "GraniteRapids",
            qenv.kernel_x86_7_3,
            "nokaslr carbyne_isa=v4 rdinit=/init",
            None,
        ),
        (
            23,
            "x86_64 CPU [TCG]: Intel ClearwaterForest (E-core Xeon)",
            "ClearwaterForest",
            qenv.kernel_x86_7_3,
            "nokaslr carbyne_isa=v3 rdinit=/init",
            None,
        ),
        (
            24,
            "x86_64 CPU [TCG]: Intel Denverton (Atom server)",
            "Denverton",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl rdinit=/init",
            None,
        ),
        (
            25,
            "x86_64 CPU [TCG]: AMD EPYC (Zen 1)",
            "EPYC",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl carbyne_isa=v3 rdinit=/init",
            None,
        ),
        (
            26,
            "x86_64 CPU [TCG]: AMD EPYC-Rome (Zen 2 + UMIP)",
            "EPYC-Rome",
            qenv.kernel_x86_6_18,
            "nokaslr no5lvl carbyne_isa=v3 rdinit=/init",
            None,
        ),
        (
            27,
            "x86_64 CPU [TCG]: AMD EPYC-Milan (Zen 3 + PKU + FSRM)",
            "EPYC-Milan",
            qenv.kernel_x86_6_18,
            "nokaslr no5lvl carbyne_isa=v3 rdinit=/init",
            None,
        ),
        (
            28,
            "x86_64 CPU [TCG]: AMD EPYC-Genoa (Zen 4 + LA57 + CET SHSTK)",
            "EPYC-Genoa,+la57",
            qenv.kernel_x86_7_3,
            "nokaslr carbyne_expect_la57=1 carbyne_isa=v4 rdinit=/init",
            "LA57_VERIFIED=1",
        ),
        (
            29,
            "x86_64 CPU [TCG]: AMD EPYC-Turin (Zen 5)",
            "EPYC-Turin",
            qenv.kernel_x86_7_3,
            "nokaslr carbyne_isa=v4 rdinit=/init",
            None,
        ),
        (
            30,
            "x86_64 CPU [TCG]: Hygon Dhyana",
            "Dhyana",
            qenv.kernel_x86_6_12,
            "nokaslr no5lvl rdinit=/init",
            None,
        ),
    )

    if group == "x86-tcg-1":
        selected_tcg = tuple(s for s in tcg_x86_specs if s[0] <= X86_TCG_SHARD1_MAX_ID)
    elif group == "x86-tcg-2":
        selected_tcg = tuple(s for s in tcg_x86_specs if s[0] > X86_TCG_SHARD1_MAX_ID)
    else:
        selected_tcg = tcg_x86_specs

    return [
        X86VmCheck(
            check_id=cid,
            label=label,
            priority=10,
            accel="tcg",
            cpu=cpu,
            kernel=kernel,
            initrd=musl_x86_initrd,
            cmdline=cmdline,
            expect_marker="CARBYNE_VM_PASS",
            extra_marker=extra,
        )
        for cid, label, cpu, kernel, cmdline, extra in selected_tcg
    ]


def _build_aarch64_checks(
    qenv: QemuEnv,
    initrds: InitrdSet,
    *,
    has_kvm: bool,
) -> list[MatrixCheck]:
    musl_arm64_initrd = _require_initrd(initrds.musl_arm64, "musl_arm64")
    next_id = 32 if has_kvm else 31
    # `pauth-impdef=on` uses QEMU's fast implementation-defined PAC cipher instead of software
    # QARMA5 on every kernel call while still enforcing Armv9 PAC + BTI + SVE.
    return [
        UserArm64Check(
            check_id=3,
            label=(
                "qemu-aarch64 user-mode across Armv8.0..Armv9 CPUs "
                "(cortex-a53, cortex-a72, neoverse-n1, max/BTI)"
            ),
            priority=41,
        ),
        Arm64VmCheck(
            check_id=next_id,
            label="AArch64 VM [TCG]: Cortex-A53 (Armv8.0-A baseline) on Linux 6.12 LTS",
            priority=2,
            cpu="cortex-a53",
            kernel=qenv.kernel_arm64_6_12,
            initrd=musl_arm64_initrd,
        ),
        Arm64VmCheck(
            check_id=next_id + 1,
            label="AArch64 VM [TCG]: Max (Armv9 + BTI + PAC + SVE) on Linux 6.18 LTS",
            priority=1,
            cpu="max,pauth-impdef=on",
            kernel=qenv.kernel_arm64_6_18,
            initrd=musl_arm64_initrd,
            extra_marker="ARM64_SVE_VERIFIED=1",
        ),
    ]


def _build_check_plan(qenv: QemuEnv, initrds: InitrdSet, group: QemuGroup) -> list[MatrixCheck]:
    kvm_dev = Path("/dev/kvm")
    has_kvm = kvm_dev.exists() and os.access(kvm_dev, os.R_OK | os.W_OK)
    fast_accel = "kvm" if has_kvm else "tcg"
    fast_cpu = "host" if has_kvm else "max"

    checks: list[MatrixCheck] = []
    if group in ("all", "kernels-os"):
        checks.extend(
            _build_kernels_os_checks(
                qenv,
                initrds,
                has_kvm=has_kvm,
                fast_accel=fast_accel,
                fast_cpu=fast_cpu,
            )
        )

    if group in ("all", "x86-tcg-1", "x86-tcg-2"):
        checks.extend(_build_x86_tcg_checks(qenv, initrds, group))

    if group in ("all", "aarch64"):
        checks.extend(_build_aarch64_checks(qenv, initrds, has_kvm=has_kvm))

    return checks


def _parse_args(argv: Sequence[str] | None = None) -> QemuGroup:
    parser = argparse.ArgumentParser(
        description="Run the Nix-pinned QEMU hardware, kernel, and OS verification matrix."
    )

    parser.add_argument(
        "--group",
        choices=("all", "kernels-os", "x86-tcg-1", "x86-tcg-2", "aarch64"),
        default="all",
        help="Subset of the QEMU matrix to build and execute (default: all).",
    )

    ns = parser.parse_args(argv)
    match ns.group:
        case "all":
            return "all"
        case "kernels-os":
            return "kernels-os"
        case "x86-tcg-1":
            return "x86-tcg-1"
        case "x86-tcg-2":
            return "x86-tcg-2"
        case "aarch64":
            return "aarch64"
        case other:
            raise ScriptError(f"unknown QEMU group: {other}")


def main() -> int:
    group = _parse_args()
    spec = GROUP_SPECS[group]
    qenv = QemuEnv.from_environ()
    work_dir = Path(tempfile.mkdtemp(prefix="carbyne-qemu-matrix."))

    try:
        bins = _build_all_binaries(qenv, work_dir, spec)

        if spec.verify_elf:
            _log_step(
                "Verifying static ELF headers, Linux ABI notes, W^X segments, and 64 KiB alignment"
            )

            elf_count = verify_suite_binaries(
                debug_x86=bins.dbg_x86,
                release_x86=bins.rel_x86,
                debug_arm64=bins.dbg_arm64,
                release_arm64=bins.rel_arm64,
            )

            print(f"verify-elf ok ({elf_count} debug/release x86_64 + aarch64 binaries verified)")
            print(
                "  [PASS 01] ELF invariants verified on x86_64 and aarch64 "
                "(including minimal zero-call binary)",
                flush=True,
            )

        initrds = _build_all_initrds(qenv, bins, work_dir, spec)
        checks = _build_check_plan(qenv, initrds, group)
        scheduled = sorted(checks, key=lambda c: (c.priority, c.check_id))

        workers = cpu_workers()
        _log_step(
            f"Executing QEMU verification group '{group}' "
            f"({len(scheduled)} checks, {workers} workers)"
        )

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_execute_check, qenv, bins, work_dir, chk) for chk in scheduled]
            outcomes = sorted((fut.result() for fut in futures), key=lambda o: o.check_id)

        failed = False
        for outcome in outcomes:
            if outcome.ok:
                print(f"  [PASS {outcome.check_id:02d}] {outcome.label}")
            else:
                failed = True
                print(f"  [FAIL {outcome.check_id:02d}] {outcome.label}", file=sys.stderr)
                if outcome.details:
                    print(outcome.details, file=sys.stderr)

        if failed:
            return 1

        total = len(outcomes) + (1 if spec.verify_elf else 0)
        banner = "=" * 60
        print(f"\n{banner}")

        if group == "all":
            print(f"ALL {total} QEMU HARDWARE, KERNEL, AND OS VERIFICATION CHECKS PASSED!")
        else:
            print(f"ALL {total} QEMU VERIFICATION CHECKS PASSED (group={group})!")

        print(banner)
        return 0
    finally:
        _force_rmtree(work_dir)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        raise SystemExit(1) from None
