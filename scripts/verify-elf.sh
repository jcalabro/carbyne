#!/usr/bin/env bash
set -euo pipefail

# Fast, zero-QEMU static verification of `rcore` ELF binaries across `x86_64` and `aarch64`.
# Uses `llvm-readobj` and `llvm-objdump` from the pinned Rust sysroot (`llvm-tools`).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
LLVM_BIN="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin"
READOBJ="$LLVM_BIN/llvm-readobj"
OBJDUMP="$LLVM_BIN/llvm-objdump"

find_bin() {
    local dir="$1"
    local name="$2"
    find "$dir" -maxdepth 6 -name "${name}-*" -executable -type f -printf '%T@ %p\n' \
        | sort -nr | head -n 1 | cut -d' ' -f2-
}

verify_common_elf() {
    local bin="$1"
    local expected_machine="$2"
    local expected_abi="$3"

    local hdr
    hdr="$("$READOBJ" --elf-output-style=GNU -h -l -n "$bin")"

    # 1. Pure static ET_EXEC with Linux/GNU OSABI and no PT_INTERP / DYNAMIC
    grep -q "Type: *EXEC" <<<"$hdr"
    grep -q "Machine: *$expected_machine" <<<"$hdr"
    ! grep -q "INTERP" <<<"$hdr"
    ! grep -q "DYNAMIC" <<<"$hdr"

    # 2. Strict W^X: GNU_STACK must be RW (never RWE), and no segment may be RWE
    grep -E "GNU_STACK.*RW($| )" <<<"$hdr" >/dev/null
    ! grep -q "RWE" <<<"$hdr"

    # 3. 64 KiB (`0x10000`) PT_LOAD alignment for 4K / 16K / 64K kernel & emulator compatibility
    grep -E "LOAD.*0x10000" <<<"$hdr" >/dev/null

    # 4. Linux `.note.ABI-tag` retained even in stripped LTO / zero-call binaries
    grep -q "NT_GNU_ABI_TAG" <<<"$hdr"
    grep -q "OS: Linux, ABI: $expected_abi" <<<"$hdr"
}

cargo build --target x86_64-unknown-linux-gnu --tests
cargo build --release --target x86_64-unknown-linux-gnu --tests
cargo build --target aarch64-unknown-linux-gnu --tests
cargo build --release --target aarch64-unknown-linux-gnu --tests

for name in smoke minimal_entry startup_and_mem entrypoint_abi_probe kernel_edge_runner alloc_suite alloc_bench; do
    x86_dbg="$(find_bin target/x86_64-unknown-linux-gnu/debug "$name")"
    x86_rel="$(find_bin target/x86_64-unknown-linux-gnu/release "$name")"
    arm_dbg="$(find_bin target/aarch64-unknown-linux-gnu/debug "$name")"
    arm_rel="$(find_bin target/aarch64-unknown-linux-gnu/release "$name")"

    verify_common_elf "$x86_dbg" "Advanced Micro Devices X86-64" "2.6.32"
    verify_common_elf "$x86_rel" "Advanced Micro Devices X86-64" "2.6.32"
    verify_common_elf "$arm_dbg" "AArch64" "3.7.0"
    verify_common_elf "$arm_rel" "AArch64" "3.7.0"

    # 5. Verify `_start` landing pads, stack setup, and undefined-instruction traps in debug builds
    x86_start="$("$OBJDUMP" -d --x86-asm-syntax=intel "$x86_dbg" | grep -A 8 '<_start>:')"
    grep -q "endbr64" <<<"$x86_start"
    grep -q "xor.*ebp, ebp" <<<"$x86_start"
    grep -q "cld" <<<"$x86_start"
    grep -q "mov.*rdi, rsp" <<<"$x86_start"
    grep -q "and.*rsp, -0x10" <<<"$x86_start"
    grep -q "ud2" <<<"$x86_start"

    arm_start="$("$OBJDUMP" -d "$arm_dbg" | grep -A 8 '<_start>:')"
    grep -q "bti.*c" <<<"$arm_start"
    grep -q "mov.*x29, #0x0" <<<"$arm_start"
    grep -q "mov.*x30, #0x0" <<<"$arm_start"
    grep -q "mov.*x0, sp" <<<"$arm_start"
    grep -q "and.*sp, x0, #0xfffffffffffffff0" <<<"$arm_start"
    grep -q "udf.*#0x0" <<<"$arm_start"

    # 6. Verify DWARF unwind termination (`DW_CFA_undefined` on rip/rbp and x30/x29)
    x86_cfi="$("$OBJDUMP" --dwarf=frames "$x86_dbg")"
    grep -q "DW_CFA_undefined: reg16" <<<"$x86_cfi"
    grep -q "DW_CFA_undefined: reg6" <<<"$x86_cfi"

    arm_cfi="$("$OBJDUMP" --dwarf=frames "$arm_dbg")"
    grep -q "DW_CFA_undefined: reg30" <<<"$arm_cfi"
    grep -q "DW_CFA_undefined: reg29" <<<"$arm_cfi"

    # 7. Baseline x86-64-v1 ISA purity check: ensure zero VEX/EVEX (`ymm`/`zmm`) registers
    #    appear in baseline release builds so binaries run back to 2003 Opteron / 2006 Core 2.
    if "$OBJDUMP" -d --x86-asm-syntax=intel "$x86_rel" | grep -Eq '\b(ymm|zmm)[0-9]+\b'; then
        echo "ERROR: unexpected AVX/AVX-512 register found in baseline x86-64-v1 binary $x86_rel" >&2
        exit 1
    fi
done

echo "verify-elf ok (14 debug/release x86_64 + aarch64 binaries verified)"
