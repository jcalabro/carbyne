#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Mach-O binary audit for Apple Darwin targets (counterpart to `scripts/verify_elf.py`).

Checks every built Mach-O executable for:
  1. Architecture (`ARM64`) and `LC_BUILD_VERSION` platform + `minos` (`15.4` macOS / `18.4` iOS).
  2. `LC_LOAD_DYLIB`: sole allowed dylib is `/usr/lib/libSystem.B.dylib` (or Security if enabled).
  3. Undefined imported symbols strictly inside the checked-in public `libSystem.B.dylib` allowlist.
  4. Disassembly of `__TEXT,__text` (and `__TEXT,__carbyne_isa`):
     - Zero raw `svc` instructions (direct XNU syscalls are forbidden).
     - Zero writes/references to platform-reserved register `x18` / `w18`.
     - Zero ISA extension instructions above the target baseline (`apple-m1` on macOS, `apple-a12`
       on iOS) outside `__TEXT,__carbyne_isa`.
  5. Valid ad-hoc code signature (`codesign -v --strict`).
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from _lib import (
    ScriptError,
    cpu_workers,
    parse_cargo_binaries,
    require_tool,
    run_cmd,
)

DARWIN_TARGET: Final[str] = "aarch64-apple-darwin"
ALLOWED_SYSTEM_DYLIB: Final[str] = "/usr/lib/libSystem.B.dylib"
SECURITY_FRAMEWORK_DYLIB: Final[str] = (
    "/System/Library/Frameworks/Security.framework/Versions/A/Security"
)
COREFOUNDATION_FRAMEWORK_DYLIB: Final[str] = (
    "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
)
IOS_SECURITY_FRAMEWORK_DYLIB: Final[str] = "/System/Library/Frameworks/Security.framework/Security"
IOS_COREFOUNDATION_FRAMEWORK_DYLIB: Final[str] = (
    "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
)
SECURITY_DYLIBS: Final[frozenset[str]] = frozenset(
    {
        ALLOWED_SYSTEM_DYLIB,
        SECURITY_FRAMEWORK_DYLIB,
        COREFOUNDATION_FRAMEWORK_DYLIB,
    }
)
IOS_SECURITY_DYLIBS: Final[frozenset[str]] = frozenset(
    {
        ALLOWED_SYSTEM_DYLIB,
        IOS_SECURITY_FRAMEWORK_DYLIB,
        IOS_COREFOUNDATION_FRAMEWORK_DYLIB,
    }
)
ALLOWED_IOS_SYMBOLS: Final[frozenset[str]] = frozenset(
    {
        "_os_proc_available_memory",
        "_CCRandomGenerateBytes",
    }
)
# Workspace binaries that explicitly opt into `TrustPolicy::System`. Every other binary must
# dead-strip Security.framework and CoreFoundation.framework completely (E33).
SYSTEM_TRUST_BINARIES: Final[frozenset[str]] = frozenset(
    {
        "tls_os_suite",
        "tls_interop",
        "http_suite",
        "http_interop",
        "carbyne_http_server",
    }
)
ALLOWED_SECURITY_SYMBOLS: Final[frozenset[str]] = frozenset(
    {
        "_CFArrayCreate",
        "_CFDataCreate",
        "_CFDateCreate",
        "_CFRelease",
        "_CFStringCreateWithBytes",
        "_SecCertificateCreateWithData",
        "_SecPolicyCreateSSL",
        "_SecTrustCreateWithCertificates",
        "_SecTrustEvaluateWithError",
        "_SecTrustSetVerifyDate",
        "_kCFTypeArrayCallBacks",
    }
)

# Public `libSystem.B.dylib` symbols imported by `carbyne-sys` and LLVM lowering.
# Rejects private Apple SPI (`_ulock_*`, `_kevent_qos`, `_bsdthread_*`, etc.).
ALLOWED_PUBLIC_SYMBOLS: Final[frozenset[str]] = frozenset(
    {
        # Error / process / startup
        "___error",
        "__exit",
        "_abort",
        "_getpagesize",
        "_getpid",
        "_getppid",
        "_kill",
        "_waitpid",
        "_posix_spawn",
        "_posix_spawn_file_actions_init",
        "_posix_spawn_file_actions_destroy",
        "_posix_spawn_file_actions_adddup2",
        "_posix_spawn_file_actions_addinherit_np",
        "_posix_spawn_file_actions_addfchdir_np",
        "_posix_spawnattr_init",
        "_posix_spawnattr_destroy",
        "_posix_spawnattr_setflags",
        "_posix_spawnattr_setsigmask",
        "_posix_spawnattr_setsigdefault",
        "_sigaction",
        "_DNSServiceGetAddrInfo",
        "_DNSServiceRefSockFD",
        "_DNSServiceProcessResult",
        "_DNSServiceRefDeallocate",
        "_confstr",
        "_sysctlbyname",
        "_getrusage",
        # Memory
        "_mmap",
        "_mprotect",
        "_munmap",
        "_mlock",
        "_madvise",
        # LLVM compiler-rt / libc string & 128-bit builtins (public `libSystem.B.dylib`)
        "___assert_rtn",
        "_bzero",
        "_bcmp",
        "_memcmp",
        "_memcpy",
        "_memmove",
        "_memset",
        "_memset_pattern4",
        "_memset_pattern8",
        "_memset_pattern16",
        "_strlen",
        "___divti3",
        "___modti3",
        "___udivti3",
        "___umodti3",
        "___udivmodti4",
        "___multi3",
        "_fmod",
        "_fmodf",
        # Time & entropy
        "_clock_gettime_nsec_np",
        "_clock_gettime",
        "_getentropy",
        # File / descriptor I/O
        "_close",
        "_dup",
        "_read",
        "_write",
        "_pread",
        "_pwrite",
        "_preadv",
        "_pwritev",
        "_ftruncate",
        "_pipe",
        "_openat",
        "_fcntl",
        "_mkdirat",
        "_unlinkat",
        "_renameatx_np",
        "_symlinkat",
        "_fstat",
        "_fstatat",
        "_kqueue",
        "_kevent64",
        "_proc_pidinfo",
        # Address wait/wake (macOS 14.4+ / iOS 17.4+)
        "_os_sync_wait_on_address",
        "_os_sync_wait_on_address_with_timeout",
        "_os_sync_wake_by_address_any",
        "_os_sync_wake_by_address_all",
        # Threads & QoS
        "_pthread_attr_init",
        "_pthread_attr_destroy",
        "_pthread_attr_setstack",
        "_pthread_attr_set_qos_class_np",
        "_pthread_set_qos_class_self_np",
        "_pthread_setname_np",
        "_pthread_threadid_np",
        "_pthread_create",
        "_pthread_join",
        "_sched_yield",
        # Sockets
        "_socket",
        "_setsockopt",
        "_getsockopt",
        "_bind",
        "_listen",
        "_accept",
        "_connect",
        "_shutdown",
        "_getsockname",
        "_getpeername",
        "_recv",
        "_send",
        "_recvfrom",
        "_sendto",
        "_recvmsg",
        "_sendmsg",
        # Dynamic lookup used only by benchmark/audit harnesses (`mem_bench`, `darwin_heap_quiet`)
        "_dlopen",
        "_dlsym",
        "_malloc_logger",
        # Darwin dyld stub binder / stack check
        "dyld_stub_binder",
        "___stack_chk_fail",
        "___stack_chk_guard",
    }
)

INSN_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]+:\s+[0-9a-fA-F]+\s+(.+)$")
SVC_RE: Final[re.Pattern[str]] = re.compile(r"^svc\b")
X18_RE: Final[re.Pattern[str]] = re.compile(r"\b[xw]18\b")

# Instructions strictly above `apple-m1` (Armv8.5-A), forbidden outside `__TEXT,__carbyne_isa`.
FORBIDDEN_ABOVE_M1_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"smstart|smstop|fmopa|umopa|smopa|sumopa|usmopa"
    r"|bfdot|bfmmla|bfmlal[bt]?|bfcvt"
    r"|smmla|ummla|usmmla"
    r"|cpyfp|cpyfm|cpyfe|setp|setm|sete"
    r"|ptrue|whilelt|whilelo|whilele|whilels"
    r"|sm3[a-z0-9]*|sm4[a-z0-9]*"
    r"|z[0-9]+\.[bhsdq]"
    r")\b"
)

# Additional instructions above `apple-a12` (Armv8.3-A) baseline for iOS checks.
FORBIDDEN_ABOVE_A12_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:eor3|rax1|xar|bcax|sha512h2?|sha512su[01])\b"
)


@dataclass(frozen=True, slots=True)
class MachoTools:
    objdump: Path
    nm: Path
    codesign: Path | None


def resolve_macho_tools() -> MachoTools:
    rustc = require_tool("rustc")
    sysroot = Path(run_cmd([rustc, "--print", "sysroot"]).stdout.strip())
    vv_out = run_cmd([rustc, "-vV"]).stdout
    host_triple = ""
    for line in vv_out.splitlines():
        if line.startswith("host: "):
            host_triple = line.removeprefix("host: ").strip()
            break
    if not host_triple:
        raise ScriptError("failed to parse host triple from `rustc -vV`")

    bin_dir = sysroot / "lib" / "rustlib" / host_triple / "bin"
    objdump = bin_dir / "llvm-objdump"
    nm = bin_dir / "llvm-nm"
    for tool in (objdump, nm):
        if not tool.is_file() or not os.access(tool, os.X_OK):
            raise ScriptError(f"missing executable LLVM tool: {tool}")

    codesign_path = Path("/usr/bin/codesign")
    codesign = codesign_path if codesign_path.is_file() else None
    return MachoTools(objdump=objdump, nm=nm, codesign=codesign)


@dataclass(frozen=True, slots=True)
class AuditSpec:
    expected_platform: str
    expected_minos: str
    allow_security: bool
    is_ios: bool


@dataclass(frozen=True, slots=True)
class MachoHeaderScan:
    found_build_ver: bool
    build_platform: str
    build_minos: str
    dylibs: tuple[str, ...]
    has_code_sig: bool


def _parse_macho_headers(out: str) -> MachoHeaderScan:
    cur_cmd = ""
    found_build_ver = False
    build_platform = ""
    build_minos = ""
    dylibs: list[str] = []
    has_code_sig = False

    for raw in out.splitlines():
        line = raw.strip()
        if line.startswith("cmd "):
            cur_cmd = line.removeprefix("cmd ").strip()
            found_build_ver = found_build_ver or cur_cmd == "LC_BUILD_VERSION"
            has_code_sig = has_code_sig or cur_cmd == "LC_CODE_SIGNATURE"
        elif cur_cmd == "LC_BUILD_VERSION":
            if line.startswith("platform "):
                build_platform = line.removeprefix("platform ").strip().lower()
            elif line.startswith("minos "):
                build_minos = line.removeprefix("minos ").strip()
        elif cur_cmd in (
            "LC_LOAD_DYLIB",
            "LC_LOAD_WEAK_DYLIB",
            "LC_REEXPORT_DYLIB",
        ) and line.startswith("name "):
            dylibs.append(line.removeprefix("name ").split(" (offset", 1)[0].strip())

    return MachoHeaderScan(
        found_build_ver=found_build_ver,
        build_platform=build_platform,
        build_minos=build_minos,
        dylibs=tuple(dylibs),
        has_code_sig=has_code_sig,
    )


def _is_system_trust_binary(binary: Path) -> bool:
    stem = binary.name
    return any(stem == name or stem.startswith(f"{name}-") for name in SYSTEM_TRUST_BINARIES)


def _allowed_symbols(spec: AuditSpec) -> frozenset[str]:
    syms = ALLOWED_PUBLIC_SYMBOLS
    if spec.is_ios:
        syms = syms | ALLOWED_IOS_SYMBOLS
    if spec.allow_security:
        syms = syms | ALLOWED_SECURITY_SYMBOLS
    return syms


def _verify_headers(tools: MachoTools, binary: Path, spec: AuditSpec) -> tuple[str, ...]:
    out = run_cmd([str(tools.objdump), "--macho", "--private-headers", str(binary)]).stdout
    if "ARM64" not in out:
        raise ScriptError(f"{binary}: Mach-O header is not ARM64")

    scan = _parse_macho_headers(out)
    if not scan.found_build_ver:
        raise ScriptError(f"{binary}: missing LC_BUILD_VERSION load command")
    if scan.build_platform != spec.expected_platform:
        raise ScriptError(
            f"{binary}: LC_BUILD_VERSION platform={scan.build_platform!r}, "
            f"expected {spec.expected_platform!r}"
        )
    if scan.build_minos != spec.expected_minos:
        raise ScriptError(
            f"{binary}: LC_BUILD_VERSION minos={scan.build_minos!r}, "
            f"expected {spec.expected_minos!r}"
        )

    sec_dylibs = IOS_SECURITY_DYLIBS if spec.is_ios else SECURITY_DYLIBS
    allowed = sec_dylibs if spec.allow_security else frozenset({ALLOWED_SYSTEM_DYLIB})
    if ALLOWED_SYSTEM_DYLIB not in scan.dylibs:
        raise ScriptError(
            f"{binary}: missing {ALLOWED_SYSTEM_DYLIB} in LC_LOAD_DYLIB ({scan.dylibs})"
        )
    unexpected = [d for d in scan.dylibs if d not in allowed]
    if unexpected:
        raise ScriptError(f"{binary}: forbidden LC_LOAD_DYLIB entries: {unexpected}")
    if not scan.has_code_sig:
        raise ScriptError(f"{binary}: missing LC_CODE_SIGNATURE load command")
    return scan.dylibs


def _verify_imports(tools: MachoTools, binary: Path, spec: AuditSpec) -> None:
    allowed_syms = _allowed_symbols(spec)
    out = run_cmd([str(tools.nm), "-u", str(binary)]).stdout
    bad_syms = [
        raw.strip().split()[-1]
        for raw in out.splitlines()
        if raw.strip() and raw.strip().split()[-1] not in allowed_syms
    ]
    if bad_syms:
        raise ScriptError(
            f"{binary}: disallowed imported symbols (private SPI or unapproved API): "
            + ", ".join(sorted(set(bad_syms)))
        )


def _ver_tuple(ver: str) -> tuple[int, ...]:
    parts: list[int] = []
    for p in ver.split("."):
        if not p.isdigit():
            return ()
        parts.append(int(p))
    return tuple(parts)


NM_DEFINED_MIN_COLS: Final[int] = 3


def _check_archive_member_header(
    archive: Path,
    member_name: str,
    block: str,
    spec: AuditSpec,
    expected_ver: tuple[int, ...],
) -> bool:
    if "ARM64" not in block:
        raise ScriptError(f"{archive}({member_name}): object member is not ARM64")
    scan = _parse_macho_headers(block)
    is_carbyne_member = member_name.startswith("carbyne")
    if not scan.found_build_ver:
        if is_carbyne_member:
            raise ScriptError(f"{archive}({member_name}): missing LC_BUILD_VERSION in object")
        return False

    if scan.build_platform != spec.expected_platform:
        raise ScriptError(
            f"{archive}({member_name}): LC_BUILD_VERSION platform={scan.build_platform!r}, "
            f"expected {spec.expected_platform!r}"
        )
    if is_carbyne_member:
        if scan.build_minos != spec.expected_minos:
            raise ScriptError(
                f"{archive}({member_name}): LC_BUILD_VERSION minos={scan.build_minos!r}, "
                f"expected {spec.expected_minos!r}"
            )
        return True

    got_ver = _ver_tuple(scan.build_minos)
    if not got_ver or got_ver > expected_ver:
        raise ScriptError(
            f"{archive}({member_name}): LC_BUILD_VERSION minos={scan.build_minos!r}, "
            f"exceeds {spec.expected_minos!r}"
        )
    return False


def _verify_archive_headers(tools: MachoTools, archive: Path, spec: AuditSpec) -> None:
    out = run_cmd([str(tools.objdump), "--macho", "--private-headers", str(archive)]).stdout
    # Split per archive member header (`archive.a(member.o):`).
    header_re = re.compile(r"(?m)^[^\n]+\(([^)]+)\):\s*$")
    matches = list(header_re.finditer(out))
    if not matches:
        raise ScriptError(f"{archive}: no Mach-O object members found in static archive")

    saw_carbyne_build_ver = 0
    expected_ver = _ver_tuple(spec.expected_minos)
    for idx, m in enumerate(matches):
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(out)
        block = out[start:end]
        if "Mach header" not in block:
            continue
        if _check_archive_member_header(archive, m.group(1), block, spec, expected_ver):
            saw_carbyne_build_ver += 1

    if saw_carbyne_build_ver == 0:
        raise ScriptError(f"{archive}: no carbyne object member carried LC_BUILD_VERSION")


def _verify_archive_imports(tools: MachoTools, archive: Path, spec: AuditSpec) -> None:
    allowed_syms = _allowed_symbols(spec)
    defined_out = run_cmd([str(tools.nm), "--defined-only", "-g", str(archive)]).stdout
    defined_syms: set[str] = set()
    for raw in defined_out.splitlines():
        parts = raw.strip().split()
        if len(parts) >= NM_DEFINED_MIN_COLS:
            defined_syms.add(parts[-1])

    undef_out = run_cmd([str(tools.nm), "-u", str(archive)]).stdout
    bad_syms: set[str] = set()
    for raw in undef_out.splitlines():
        s = raw.strip()
        if not s or s.endswith(":"):
            continue
        sym = s.split()[-1]
        if sym in defined_syms or sym in allowed_syms:
            continue
        # Rust staticlibs may carry compiler-internal references resolved by other archive members
        # or linker-synthesized unwind/panic hooks; reject any non-allowlisted external symbol.
        bad_syms.add(sym)
    if bad_syms:
        raise ScriptError(
            f"{archive}: disallowed undefined external symbols: " + ", ".join(sorted(bad_syms))
        )


def _verify_isa_section(tools: MachoTools, binary: Path) -> None:
    isa_res = run_cmd(
        [str(tools.objdump), "--macho", "-d", "--section=__TEXT,__carbyne_isa", str(binary)],
        check_rc=False,
    )
    if isa_res.returncode != 0 or not isa_res.stdout:
        return
    for raw in isa_res.stdout.splitlines():
        m = INSN_LINE_RE.match(raw)
        if m is None:
            continue
        insn = m.group(1).split(";", 1)[0].strip()
        if SVC_RE.search(insn):
            raise ScriptError(
                f"{binary}: raw `svc` instruction found in __TEXT,__carbyne_isa: {raw.strip()}"
            )
        if X18_RE.search(insn):
            raise ScriptError(f"{binary}: `x18` referenced in __TEXT,__carbyne_isa: {raw.strip()}")


def _scan_text_disassembly(out: str, *, is_ios: bool) -> tuple[list[str], list[str], list[str]]:
    bad_svc: list[str] = []
    bad_x18: list[str] = []
    bad_isa: list[str] = []

    for raw in out.splitlines():
        if "<unknown>" in raw:
            bad_isa.append(raw.strip())
            continue
        m = INSN_LINE_RE.match(raw)
        if m is None:
            continue
        insn = m.group(1).split(";", 1)[0].strip()
        if SVC_RE.search(insn):
            bad_svc.append(raw.strip())
        if X18_RE.search(insn):
            bad_x18.append(raw.strip())
        if FORBIDDEN_ABOVE_M1_RE.search(insn) or (is_ios and FORBIDDEN_ABOVE_A12_RE.search(insn)):
            bad_isa.append(raw.strip())
    return bad_svc, bad_x18, bad_isa


def _verify_disassembly(tools: MachoTools, binary: Path, *, is_ios: bool) -> None:
    baseline_cpu = "apple-a12" if is_ios else "apple-m1"
    res = run_cmd(
        [
            str(tools.objdump),
            "--macho",
            "-d",
            f"--mcpu={baseline_cpu}",
            "--section=__TEXT,__text",
            str(binary),
        ]
    )
    if "invalid instruction encoding" in res.stderr:
        raise ScriptError(
            f"{binary}: instruction above {baseline_cpu} baseline found in __TEXT,__text "
            f"(llvm-objdump --mcpu={baseline_cpu} reported invalid instruction encoding)"
        )

    bad_svc, bad_x18, bad_isa = _scan_text_disassembly(res.stdout, is_ios=is_ios)

    if bad_svc:
        raise ScriptError(
            f"{binary}: raw `svc` instruction found in __TEXT,__text:\n  "
            + "\n  ".join(bad_svc[:5])
        )
    if bad_x18:
        raise ScriptError(
            f"{binary}: platform-reserved register `x18` referenced in __TEXT,__text:\n  "
            + "\n  ".join(bad_x18[:5])
        )
    if bad_isa:
        raise ScriptError(
            f"{binary}: above-baseline ISA instruction outside __TEXT,__carbyne_isa:\n  "
            + "\n  ".join(bad_isa[:5])
        )

    _verify_isa_section(tools, binary)


def _verify_codesign(tools: MachoTools, binary: Path) -> None:
    if tools.codesign is None:
        return
    run_cmd([str(tools.codesign), "-v", "--strict", str(binary)])


def audit_binary(tools: MachoTools, binary: Path, spec: AuditSpec) -> tuple[str, tuple[str, ...]]:
    if binary.suffix == ".a":
        _verify_archive_headers(tools, binary, spec)
        _verify_archive_imports(tools, binary, spec)
        _verify_disassembly(tools, binary, is_ios=spec.is_ios)
        return binary.name, ()
    dylibs = _verify_headers(tools, binary, spec)
    _verify_imports(tools, binary, spec)
    _verify_disassembly(tools, binary, is_ios=spec.is_ios)
    _verify_codesign(tools, binary)
    return binary.name, dylibs


def _run_workspace_audit(
    tools: MachoTools, binaries: list[Path], *, platform_name: str, minos: str, allow_security: bool
) -> tuple[int, int]:
    is_ios = platform_name in ("ios", "iossimulator")
    sec_dylib = IOS_SECURITY_FRAMEWORK_DYLIB if is_ios else SECURITY_FRAMEWORK_DYLIB
    cf_dylib = IOS_COREFOUNDATION_FRAMEWORK_DYLIB if is_ios else COREFOUNDATION_FRAMEWORK_DYLIB
    libsystem_only_count = 0
    system_trust_count = 0

    def spec_for(binary: Path) -> AuditSpec:
        return AuditSpec(
            expected_platform=platform_name,
            expected_minos=minos,
            allow_security=allow_security or _is_system_trust_binary(binary),
            is_ios=is_ios,
        )

    with ThreadPoolExecutor(max_workers=cpu_workers()) as pool:
        futures = [(b, pool.submit(audit_binary, tools, b, spec_for(b))) for b in binaries]
        for binary, fut in futures:
            _, dylibs = fut.result()
            if _is_system_trust_binary(binary):
                if sec_dylib not in dylibs or cf_dylib not in dylibs:
                    raise ScriptError(
                        f"{binary}: expected Security+CoreFoundation frameworks for "
                        f"TrustPolicy::System binary, found {dylibs}"
                    )
                system_trust_count += 1
            else:
                libsystem_only_count += 1

    if libsystem_only_count == 0 or system_trust_count == 0:
        raise ScriptError(
            f"dead-strip dual-binary check incomplete: "
            f"libsystem_only={libsystem_only_count}, system_trust={system_trust_count}"
        )
    return libsystem_only_count, system_trust_count


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Mach-O binary invariants for Apple targets."
    )
    parser.add_argument(
        "--binary", action="append", default=[], help="Audit explicit Mach-O path(s)."
    )
    parser.add_argument("--platform", default="macos", help="Expected LC_BUILD_VERSION platform.")
    parser.add_argument("--minos", default="15.4", help="Expected LC_BUILD_VERSION minos.")
    parser.add_argument(
        "--allow-security",
        action="store_true",
        help="Allow Security.framework and CoreFoundation.framework.",
    )
    args = parser.parse_args(argv)

    if platform.system() != "Darwin" and not args.binary:
        print(f"verify_macho skipped on {platform.system()}")
        return 0

    tools = resolve_macho_tools()
    if args.binary:
        binaries = [Path(p) for p in args.binary]
        spec = AuditSpec(
            expected_platform=args.platform,
            expected_minos=args.minos,
            allow_security=args.allow_security,
            is_ios=args.platform in ("ios", "iossimulator"),
        )
        with ThreadPoolExecutor(max_workers=cpu_workers()) as pool:
            for fut in [pool.submit(audit_binary, tools, b, spec) for b in binaries]:
                fut.result()
        print(
            f"verify_macho ok ({len(binaries)} arm64 Mach-O binaries verified: "
            f"platform={args.platform}, minos={args.minos}, "
            f"public symbol allowlist, zero svc/x18/above-baseline ISA, valid codesign)"
        )
        return 0

    cargo = require_tool("cargo")
    res = run_cmd(
        [
            cargo,
            "build",
            "--workspace",
            "--release",
            "--target",
            DARWIN_TARGET,
            "--bins",
            "--tests",
            "--message-format=json-render-diagnostics",
        ]
    )
    found = parse_cargo_binaries(res.stdout, target_triple=DARWIN_TARGET)
    if not found:
        raise ScriptError("no Mach-O binaries discovered from cargo build output")
    binaries = sorted(found.values())
    libsystem_only_count, system_trust_count = _run_workspace_audit(
        tools,
        binaries,
        platform_name=args.platform,
        minos=args.minos,
        allow_security=args.allow_security,
    )
    print(
        f"verify_macho ok ({len(binaries)} arm64 Mach-O binaries verified: "
        f"{libsystem_only_count} libSystem-only dead-stripped, "
        f"{system_trust_count} TrustPolicy::System with Security+CoreFoundation, "
        f"platform={args.platform}, minos={args.minos}, "
        f"public symbol allowlist, zero svc/x18/above-baseline ISA, valid codesign)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
