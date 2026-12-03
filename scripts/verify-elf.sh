#!/usr/bin/env bash
set -euo pipefail

# Fast, zero-QEMU static verification of `rcore` ELF binaries across `x86_64` and `aarch64`
# (both `debug` and stripped `release` profiles). Uses `llvm-readobj` and `llvm-objdump`
# from the pinned Rust sysroot (`llvm-tools`).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
LLVM_BIN="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin"
READOBJ="$LLVM_BIN/llvm-readobj"
OBJDUMP="$LLVM_BIN/llvm-objdump"

TMP_JSON_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rcore-verify-elf.XXXXXX")"
trap 'rm -rf "$TMP_JSON_DIR"' EXIT

extract_test_bin() {
    local json_file="$1"
    local name="$2"
    local bin
    bin="$(grep "\"reason\":\"compiler-artifact\"" "$json_file" \
        | grep "\"name\":\"$name\"" \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' \
        | tail -n 1)"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "ERROR: failed to resolve executable for '$name' from $json_file" >&2
        exit 1
    fi
    printf '%s\n' "$bin"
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

    # 3. Every PT_LOAD segment must carry 64 KiB (`0x10000`) alignment for 4K / 16K / 64K kernels
    local load_lines
    load_lines="$(grep -E "^ *LOAD " <<<"$hdr")"
    [[ -n "$load_lines" ]]
    if grep -Ev "0x10000$" <<<"$load_lines" >/dev/null; then
        echo "ERROR: PT_LOAD segment without 0x10000 alignment in $bin:" >&2
        printf '%s\n' "$load_lines" >&2
        exit 1
    fi

    # 4. Linux `.note.ABI-tag` retained even in stripped LTO / zero-call binaries
    grep -q "NT_GNU_ABI_TAG" <<<"$hdr"
    grep -q "OS: Linux, ABI: $expected_abi" <<<"$hdr"
}

verify_x86_start_and_cfi() {
    local bin="$1"
    local entry_hex
    entry_hex="$("$READOBJ" --elf-output-style=GNU -h "$bin" \
        | sed -n 's/^ *Entry point address: *\(0x[0-9a-fA-F]*\)$/\1/p')"
    [[ -n "$entry_hex" ]]
    local stop_hex
    stop_hex="$(printf '0x%x' $((entry_hex + 32)))"

    local start_asm
    start_asm="$("$OBJDUMP" -d --x86-asm-syntax=intel \
        --start-address="$entry_hex" --stop-address="$stop_hex" "$bin")"
    grep -q "endbr64" <<<"$start_asm"
    grep -q "xor.*ebp, ebp" <<<"$start_asm"
    grep -q "cld" <<<"$start_asm"
    grep -q "mov.*rdi, rsp" <<<"$start_asm"
    grep -q "and.*rsp, -0x10" <<<"$start_asm"
    grep -q "ud2" <<<"$start_asm"

    local cfi
    cfi="$("$OBJDUMP" --dwarf=frames "$bin")"
    grep -q "DW_CFA_undefined: reg16" <<<"$cfi"
    grep -q "DW_CFA_undefined: reg6" <<<"$cfi"
}

verify_arm_start_and_cfi() {
    local bin="$1"
    local entry_hex
    entry_hex="$("$READOBJ" --elf-output-style=GNU -h "$bin" \
        | sed -n 's/^ *Entry point address: *\(0x[0-9a-fA-F]*\)$/\1/p')"
    [[ -n "$entry_hex" ]]
    local stop_hex
    stop_hex="$(printf '0x%x' $((entry_hex + 32)))"

    local start_asm
    start_asm="$("$OBJDUMP" -d --start-address="$entry_hex" --stop-address="$stop_hex" "$bin")"
    grep -q "bti.*c" <<<"$start_asm"
    grep -q "mov.*x29, #0x0" <<<"$start_asm"
    grep -q "mov.*x30, #0x0" <<<"$start_asm"
    grep -q "mov.*x0, sp" <<<"$start_asm"
    grep -q "and.*sp, x0, #0xfffffffffffffff0" <<<"$start_asm"
    grep -q "udf.*#0x0" <<<"$start_asm"

    local cfi
    cfi="$("$OBJDUMP" --dwarf=frames "$bin")"
    grep -q "DW_CFA_undefined: reg30" <<<"$cfi"
    grep -q "DW_CFA_undefined: reg29" <<<"$cfi"
}

verify_x86_v1_isa() {
    local bin="$1"
    local insns
    insns="$("$OBJDUMP" -d --no-show-raw-insn --x86-asm-syntax=intel "$bin" \
        | sed -n 's/^ *[0-9a-fA-F]*:[[:space:]]*//p')"

    if grep -Eq '\b(ymm|zmm)[0-9]+\b|\b(vmov|vpxor|vpor|vpand|vpcmpeq|vpmin|vpmax|vpbroadcast|vpshuf|vzero|vfmadd)[a-z0-9]*\b|\b(popcnt|crc32|lzcnt|pshufb|palignr|pcmpeqq|pcmpistri|pcmpestrm|pcmpestri|pcmpistrm|roundps|roundpd|andn|bextr|bzhi|mulx|pdep|pext|rorx|sarx|shlx|shrx|movbe)\b' <<<"$insns"; then
        echo "ERROR: post-x86-64-v1 instruction or register found in baseline binary $bin" >&2
        exit 1
    fi
}

cargo build --target x86_64-unknown-linux-gnu --tests --message-format=json > "$TMP_JSON_DIR/x86_dbg.json"
cargo build --release --target x86_64-unknown-linux-gnu --tests --message-format=json > "$TMP_JSON_DIR/x86_rel.json"
cargo build --target aarch64-unknown-linux-gnu --tests --message-format=json > "$TMP_JSON_DIR/arm_dbg.json"
cargo build --release --target aarch64-unknown-linux-gnu --tests --message-format=json > "$TMP_JSON_DIR/arm_rel.json"

for name in smoke minimal_entry startup_and_mem entrypoint_abi_probe kernel_edge_runner alloc_suite alloc_bench collections_suite collections_bench determinism_suite determinism_bench; do
    x86_dbg="$(extract_test_bin "$TMP_JSON_DIR/x86_dbg.json" "$name")"
    x86_rel="$(extract_test_bin "$TMP_JSON_DIR/x86_rel.json" "$name")"
    arm_dbg="$(extract_test_bin "$TMP_JSON_DIR/arm_dbg.json" "$name")"
    arm_rel="$(extract_test_bin "$TMP_JSON_DIR/arm_rel.json" "$name")"

    verify_common_elf "$x86_dbg" "Advanced Micro Devices X86-64" "2.6.32"
    verify_common_elf "$x86_rel" "Advanced Micro Devices X86-64" "2.6.32"
    verify_common_elf "$arm_dbg" "AArch64" "3.7.0"
    verify_common_elf "$arm_rel" "AArch64" "3.7.0"

    # Verify `_start` landing pads, stack setup, undefined traps, and `.eh_frame` CFI on BOTH debug and release
    verify_x86_start_and_cfi "$x86_dbg"
    verify_x86_start_and_cfi "$x86_rel"
    verify_arm_start_and_cfi "$arm_dbg"
    verify_arm_start_and_cfi "$arm_rel"

    # Verify baseline x86-64-v1 ISA purity across debug and release builds
    verify_x86_v1_isa "$x86_dbg"
    verify_x86_v1_isa "$x86_rel"
done

echo "verify-elf ok (44 debug/release x86_64 + aarch64 binaries verified)"
