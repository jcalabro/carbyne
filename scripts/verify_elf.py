#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
from __future__ import annotations

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Final

from _lib import (
    SUITE_NAMES,
    ScriptError,
    cpu_workers,
    parse_cargo_binaries,
    require_binary,
    require_tool,
    run_cmd,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

X86_TARGET: Final[str] = "x86_64-unknown-linux-gnu"
ARM64_TARGET: Final[str] = "aarch64-unknown-linux-gnu"

EXEC_TYPE_RE: Final[re.Pattern[str]] = re.compile(r"^EXEC(?![A-Za-z0-9_])")
ENTRY_HEX_RE: Final[re.Pattern[str]] = re.compile(r"0x[0-9a-fA-F]+")
RWE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_])RWE(?![A-Za-z0-9_])")
GNU_STACK_RW_RE: Final[re.Pattern[str]] = re.compile(r"RW(?:\s|$)")
INSN_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*[0-9a-fA-F]+:\s*(.+)$")
SECTION_HDR_RE: Final[re.Pattern[str]] = re.compile(r"^Disassembly of section ([^:]+):")
FUNC_HDR_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:")
TRAILING_SYM_RE: Final[re.Pattern[str]] = re.compile(r"\s*<[^>]*>$")
ALLOWED_ISA_SECTION: Final[str] = ".carbyne_isa"
ALLOWED_ISA_SYMBOL_MARKER: Final[str] = "__carbyne_isa_"
# At `-C opt-level=0` (debug builds), rustc does not inline `core::arch::*` intrinsic wrappers
# into `.carbyne_isa` callers, leaving stubs in `.text`. Release builds inline all of them.
DEBUG_CORE_ARCH_STUB_RE: Final[re.Pattern[str]] = re.compile(
    r"4core9core_arch(?:3x86|6x86_64|7aarch64|10arm_shared|3arm)"
)

# Rust `compiler_builtins` outline-atomics stubs check `__aarch64_have_lse_atomics` (`AT_HWCAP`
# `HWCAP_ATOMICS`) at runtime before executing LSE instructions, falling back to Armv8.0 LL/SC.
ARM64_LSE_INSN_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"cas(?:a|al|l)?[bh]?|casp(?:a|al|l)?|swp(?:a|al|l)?[bh]?"
    r"|ld(?:add|clr|eor|set|smax|smin|umax|umin)(?:a|al|l)?[bh]?"
    r")\b"
)

ARM64_OUTLINE_CBZ_W16_RE: Final[re.Pattern[str]] = re.compile(r"^cbz\s+w16,")

FORBIDDEN_X86_V2PLUS_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"(?:ymm|zmm)[0-9]+"
    r"|(?:vmov|vpxor|vpor|vpand|vpcmpeq|vpmin|vpmax|vpbroadcast|vpshuf|vzero|vfmadd)[a-z0-9]*"
    r"|popcnt|crc32|lzcnt|pshufb|palignr|pcmpeqq|pcmpistri|pcmpestrm|pcmpestri|pcmpistrm"
    r"|roundps|roundpd|andn|bextr|bzhi|mulx|pdep|pext|rorx|sarx|shlx|shrx|movbe"
    r"|xgetbv|aesenc|aesenclast|aesdec|aesdeclast|aesimc|aeskeygenassist|pclmulqdq"
    r"|sha256[a-z0-9]*|sha1[a-z0-9]*"
    r")\b"
)

# Forbidden outside `.carbyne_isa` on baseline Armv8.0-A (`Cortex-A53` without Crypto/CRC/LSE/SHA3).
FORBIDDEN_ARM64_EXT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"aese|aesd|aesmc|aesimc|pmull2?"
    r"|sha1[cpmh]|sha1su[01]|sha256h2?|sha256su[01]|sha512h2?|sha512su[01]"
    r"|eor3|rax1|xar|bcax|sm3[a-z0-9]*|sm4[a-z0-9]*"
    r"|crc32c?[bhwx]"
    r"|cas(?:a|al|l)?[bh]?|casp(?:a|al|l)?|swp(?:a|al|l)?[bh]?"
    r"|ld(?:add|clr|eor|set|smax|smin|umax|umin)(?:a|al|l)?[bh]?"
    r"|z[0-9]+\.[bhsdq]"
    r")\b"
)

X86_START_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"endbr64"),
    re.compile(r"xor.*ebp, ebp"),
    re.compile(r"cld"),
    re.compile(r"mov.*rdi, rsp"),
    re.compile(r"and.*rsp, -0x10"),
    re.compile(r"ud2"),
)

ARM64_START_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"bti.*c"),
    re.compile(r"mov.*x29, #0x0"),
    re.compile(r"mov.*x30, #0x0"),
    re.compile(r"mov.*x0, sp"),
    re.compile(r"and.*sp, x0, #0xfffffffffffffff0"),
    re.compile(r"udf.*#0x0"),
)

START_WINDOW_BYTES: Final[int] = 32


class Arch(Enum):
    X86_64 = "x86_64"
    AARCH64 = "aarch64"

    @property
    def expected_machine(self) -> str:
        return "Advanced Micro Devices X86-64" if self is Arch.X86_64 else "AArch64"

    @property
    def expected_linux_abi(self) -> str:
        return "2.6.32" if self is Arch.X86_64 else "3.7.0"

    @property
    def start_patterns(self) -> tuple[re.Pattern[str], ...]:
        return X86_START_PATTERNS if self is Arch.X86_64 else ARM64_START_PATTERNS

    @property
    def cfi_undefined_regs(self) -> tuple[str, str]:
        return ("reg16", "reg6") if self is Arch.X86_64 else ("reg30", "reg29")


@dataclass(frozen=True, slots=True)
class LlvmTools:
    readobj: Path
    objdump: Path


@dataclass(frozen=True, slots=True)
class ReadobjScan:
    ok_exec: bool
    ok_mach: bool
    ok_stack: bool
    bad_interp: bool
    bad_dyn: bool
    bad_align: bool
    load_count: int
    entry_addr: int


def resolve_llvm_tools() -> LlvmTools:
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
    readobj = bin_dir / "llvm-readobj"
    objdump = bin_dir / "llvm-objdump"
    for tool in (readobj, objdump):
        if not tool.is_file() or not os.access(tool, os.X_OK):
            raise ScriptError(f"missing executable LLVM tool: {tool}")

    return LlvmTools(readobj=readobj, objdump=objdump)


def _scan_readobj_lines(output: str, expected_machine: str) -> ReadobjScan:
    ok_exec = False
    ok_mach = False
    ok_stack = False
    bad_interp = False
    bad_dyn = False
    bad_align = False
    load_count = 0
    entry_addr = 0

    for raw_line in output.splitlines():
        line = raw_line.lstrip()
        if line.startswith("Type:"):
            ok_exec = (
                ok_exec or EXEC_TYPE_RE.search(line.removeprefix("Type:").lstrip()) is not None
            )
        elif line.startswith("Machine:"):
            ok_mach = ok_mach or line.removeprefix("Machine:").lstrip().startswith(expected_machine)
        elif line.startswith("Entry point address:"):
            match = ENTRY_HEX_RE.search(line)
            if match is not None:
                entry_addr = int(match.group(0), 16)
        elif line.startswith(("INTERP ", "DYNAMIC ")):
            bad_interp = bad_interp or line.startswith("INTERP ")
            bad_dyn = bad_dyn or line.startswith("DYNAMIC ")
        elif line.startswith("GNU_STACK "):
            ok_stack = ok_stack or GNU_STACK_RW_RE.search(line) is not None
        elif line.startswith("LOAD "):
            load_count += 1
            tokens = line.split()
            bad_align = bad_align or not tokens or tokens[-1] != "0x10000"

    return ReadobjScan(
        ok_exec=ok_exec,
        ok_mach=ok_mach,
        ok_stack=ok_stack,
        bad_interp=bad_interp,
        bad_dyn=bad_dyn,
        bad_align=bad_align,
        load_count=load_count,
        entry_addr=entry_addr,
    )


def _verify_readobj_invariants(tools: LlvmTools, binary: Path, arch: Arch) -> int:
    output = run_cmd(
        [str(tools.readobj), "--elf-output-style=GNU", "-h", "-l", "-n", str(binary)]
    ).stdout

    scan = _scan_readobj_lines(output, arch.expected_machine)
    bad_rwe = RWE_TOKEN_RE.search(output) is not None
    ok_note = "NT_GNU_ABI_TAG" in output
    ok_abi = f"OS: Linux, ABI: {arch.expected_linux_abi}" in output

    valid = (
        scan.ok_exec
        and scan.ok_mach
        and not scan.bad_interp
        and not scan.bad_dyn
        and scan.ok_stack
        and not bad_rwe
        and scan.load_count > 0
        and not scan.bad_align
        and ok_note
        and ok_abi
        and scan.entry_addr > 0
    )

    if not valid:
        raise ScriptError(
            f"ELF structural/security invariant failed for {binary} "
            f"(exec={scan.ok_exec} mach={scan.ok_mach} interp={scan.bad_interp} "
            f"dyn={scan.bad_dyn} stack={scan.ok_stack} rwe={bad_rwe} "
            f"loads={scan.load_count} bad_align={scan.bad_align} "
            f"note={ok_note} abi={ok_abi} entry=0x{scan.entry_addr:x})"
        )

    return scan.entry_addr


def _verify_start_sequence(tools: LlvmTools, binary: Path, arch: Arch, entry_addr: int) -> None:
    cmd = [str(tools.objdump), "-d"]
    if arch is Arch.X86_64:
        cmd.append("--x86-asm-syntax=intel")

    cmd.extend(
        [
            f"--start-address=0x{entry_addr:x}",
            f"--stop-address=0x{entry_addr + START_WINDOW_BYTES:x}",
            str(binary),
        ]
    )

    disasm = run_cmd(cmd).stdout
    for pattern in arch.start_patterns:
        if pattern.search(disasm) is None:
            raise ScriptError(
                f"{arch.value} _start sequence missing `{pattern.pattern}` in {binary}"
            )


def _verify_cfi_undefined_regs(tools: LlvmTools, binary: Path, arch: Arch) -> None:
    reg_a, reg_b = arch.cfi_undefined_regs
    needle_a = f"DW_CFA_undefined: {reg_a}"
    needle_b = f"DW_CFA_undefined: {reg_b}"
    found_a = False
    found_b = False

    # Stream `.eh_frame` / `.debug_frame` and stop as soon as `_start`'s FDE is verified.
    with subprocess.Popen(
        [str(tools.objdump), "--dwarf=frames", str(binary)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as proc:
        if proc.stdout is not None:
            for line in proc.stdout:
                if needle_a in line:
                    found_a = True

                if needle_b in line:
                    found_b = True

                if found_a and found_b:
                    proc.terminate()
                    break

    if not (found_a and found_b):
        raise ScriptError(
            f"{arch.value} .eh_frame CFI missing DW_CFA_undefined ({reg_a}/{reg_b}) in {binary}"
        )


def _scan_isa_disasm(
    lines: Iterable[str], forbidden_re: re.Pattern[str], *, is_debug: bool
) -> str | None:
    current_section = ""
    current_sym = ""
    prev_insn = ""

    for raw_line in lines:
        sec_match = SECTION_HDR_RE.match(raw_line)
        if sec_match is not None:
            current_section = sec_match.group(1)
            current_sym = ""
            prev_insn = ""
            continue

        hdr_match = FUNC_HDR_RE.match(raw_line)
        if hdr_match is not None:
            current_sym = hdr_match.group(1)
            prev_insn = ""
            if (
                current_section == ALLOWED_ISA_SECTION
                and current_sym != ALLOWED_ISA_SECTION
                and ALLOWED_ISA_SYMBOL_MARKER not in current_sym
            ):
                return f"non-dispatched symbol in {ALLOWED_ISA_SECTION}: {current_sym}"

            continue

        if current_section == ALLOWED_ISA_SECTION or (
            is_debug and DEBUG_CORE_ARCH_STUB_RE.search(current_sym) is not None
        ):
            continue

        line = TRAILING_SYM_RE.sub("", raw_line.rstrip())
        match = INSN_LINE_RE.match(line)
        if match is not None:
            insn = match.group(1).strip()
            if forbidden_re.search(insn) is not None and not (
                ARM64_LSE_INSN_RE.search(insn) is not None
                and ARM64_OUTLINE_CBZ_W16_RE.match(prev_insn) is not None
            ):
                return f"{current_section} {current_sym}: {line.strip()}"

            prev_insn = insn

    return None


def _verify_isa_purity(tools: LlvmTools, binary: Path, arch: Arch, *, is_debug: bool) -> None:
    cmd = [str(tools.objdump), "-d", "--no-show-raw-insn"]
    if arch is Arch.X86_64:
        cmd.append("--x86-asm-syntax=intel")
        forbidden_re = FORBIDDEN_X86_V2PLUS_RE
        label = "post-x86-64-v1"
    else:
        forbidden_re = FORBIDDEN_ARM64_EXT_RE
        label = "post-Armv8.0-baseline"

    cmd.append(str(binary))

    with subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as proc:
        offending_line = (
            _scan_isa_disasm(proc.stdout, forbidden_re, is_debug=is_debug)
            if proc.stdout is not None
            else None
        )

        if offending_line is not None:
            proc.terminate()

        stderr_text = proc.stderr.read().strip() if proc.stderr is not None else ""
        rc = proc.wait()

    if offending_line is not None:
        raise ScriptError(
            f"{label} instruction or register in baseline binary {binary}: {offending_line}"
        )

    if rc != 0:
        raise ScriptError(f"llvm-objdump failed (exit {rc}) on {binary}: {stderr_text}")


def verify_binary(tools: LlvmTools, binary: Path, arch: Arch, *, is_debug: bool = False) -> None:
    entry_addr = _verify_readobj_invariants(tools, binary, arch)
    _verify_start_sequence(tools, binary, arch, entry_addr)
    _verify_cfi_undefined_regs(tools, binary, arch)
    _verify_isa_purity(tools, binary, arch, is_debug=is_debug)


BIN_NAMES: Final[tuple[str, ...]] = ("carbyne_sim",)


def verify_suite_binaries(
    debug_x86: Mapping[str, Path],
    release_x86: Mapping[str, Path],
    debug_arm64: Mapping[str, Path],
    release_arm64: Mapping[str, Path],
) -> int:
    tools = resolve_llvm_tools()
    targets: list[tuple[Path, Arch, bool]] = []
    for suite in (*SUITE_NAMES, *BIN_NAMES):
        if suite in BIN_NAMES and suite not in debug_x86:
            continue

        targets.extend(
            (
                (
                    require_binary(debug_x86, suite, context=f"debug {X86_TARGET}"),
                    Arch.X86_64,
                    True,
                ),
                (
                    require_binary(release_x86, suite, context=f"release {X86_TARGET}"),
                    Arch.X86_64,
                    False,
                ),
                (
                    require_binary(debug_arm64, suite, context=f"debug {ARM64_TARGET}"),
                    Arch.AARCH64,
                    True,
                ),
                (
                    require_binary(release_arm64, suite, context=f"release {ARM64_TARGET}"),
                    Arch.AARCH64,
                    False,
                ),
            )
        )

    with ThreadPoolExecutor(max_workers=cpu_workers()) as pool:
        futures = [
            pool.submit(verify_binary, tools, binary, arch, is_debug=is_debug)
            for binary, arch, is_debug in targets
        ]

        for future in futures:
            future.result()

    return len(targets)


def main() -> int:
    cargo = require_tool("cargo")
    common_args = [
        "--workspace",
        "--target",
        X86_TARGET,
        "--target",
        ARM64_TARGET,
        "--bins",
        "--tests",
        "--message-format=json",
    ]

    dbg_out = run_cmd([cargo, "build", *common_args]).stdout
    rel_out = run_cmd([cargo, "build", "--release", *common_args]).stdout

    count = verify_suite_binaries(
        debug_x86=parse_cargo_binaries(dbg_out, target_triple=X86_TARGET),
        release_x86=parse_cargo_binaries(rel_out, target_triple=X86_TARGET),
        debug_arm64=parse_cargo_binaries(dbg_out, target_triple=ARM64_TARGET),
        release_arm64=parse_cargo_binaries(rel_out, target_triple=ARM64_TARGET),
    )

    print(f"verify-elf ok ({count} debug/release x86_64 + aarch64 binaries verified)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ScriptError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        raise SystemExit(1) from None
