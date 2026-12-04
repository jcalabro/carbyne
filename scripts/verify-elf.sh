#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Fast, parallel, zero-QEMU static verification of `rcore` ELF binaries across `x86_64` and
# `aarch64` (both `debug` and stripped `release` profiles). Uses `llvm-readobj` and `llvm-objdump`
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
    local target_triple="$2"
    local name="$3"
    local bin
    bin="$(awk -v tgt="/$target_triple/" -v pat="\"name\":\"$name\"" '
        index($0, "\"reason\":\"compiler-artifact\"") && index($0, pat) && index($0, tgt) {
            if (match($0, /"executable":"[^"]+"/)) {
                s = substr($0, RSTART + 14, RLENGTH - 15)
                last = s
            }
        }
        END { if (last != "") print last }
    ' "$json_file")"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "ERROR: failed to resolve executable for '$name' ($target_triple) from $json_file" >&2
        exit 1
    fi
    printf '%s\n' "$bin"
}

verify_binary() {
    local bin="$1"
    local arch="$2"
    local expected_machine expected_abi
    if [[ "$arch" == "x86_64" ]]; then
        expected_machine="Advanced Micro Devices X86-64"
        expected_abi="2.6.32"
    else
        expected_machine="AArch64"
        expected_abi="3.7.0"
    fi

    # 1-4. Single `llvm-readobj` pass checks ET_EXEC, Machine, no INTERP/DYNAMIC, strict W^X,
    # 64 KiB (`0x10000`) PT_LOAD alignment, `.note.ABI-tag`, and extracts `_start` entry address.
    local entry_hex
    entry_hex="$("$READOBJ" --elf-output-style=GNU -h -l -n "$bin" | awk \
        -v want_mach="$expected_machine" \
        -v want_abi="$expected_abi" \
        -v bin="$bin" '
        /^ *Type:/ {
            sub(/^ *Type: */, "")
            if ($0 ~ /^EXEC([^A-Za-z0-9_]|$)/) ok_exec = 1
        }
        /^ *Machine:/ {
            sub(/^ *Machine: */, "")
            if (index($0, want_mach) == 1) ok_mach = 1
        }
        /^ *Entry point address:/ {
            if (match($0, /0x[0-9a-fA-F]+/)) entry = substr($0, RSTART, RLENGTH)
        }
        /^ *INTERP / { bad_interp = 1 }
        /^ *DYNAMIC / { bad_dyn = 1 }
        /(^|[^A-Za-z0-9_])RWE([^A-Za-z0-9_]|$)/ { bad_rwe = 1 }
        /^ *GNU_STACK / && /RW($| )/ { ok_stack = 1 }
        /^ *LOAD / {
            load_cnt++
            if ($NF != "0x10000") bad_align = 1
        }
        /NT_GNU_ABI_TAG/ { ok_note = 1 }
        index($0, "OS: Linux, ABI: " want_abi) { ok_abi = 1 }
        END {
            if (!ok_exec || !ok_mach || bad_interp || bad_dyn || !ok_stack || bad_rwe || load_cnt == 0 || bad_align || !ok_note || !ok_abi || entry == "") {
                printf("ERROR: ELF structural/security invariant failed for %s (exec=%d mach=%d interp=%d dyn=%d stack=%d rwe=%d loads=%d bad_align=%d note=%d abi=%d entry=%s)\n",
                    bin, ok_exec, ok_mach, bad_interp, bad_dyn, ok_stack, bad_rwe, load_cnt, bad_align, ok_note, ok_abi, entry) > "/dev/stderr"
                exit 1
            }
            print entry
        }
    ')"

    local stop_hex
    stop_hex="$(printf '0x%x' $((entry_hex + 32)))"

    # 5-6. Verify `_start` landing pads, stack setup, undefined traps, and `.eh_frame` CFI.
    if [[ "$arch" == "x86_64" ]]; then
        "$OBJDUMP" -d --x86-asm-syntax=intel \
            --start-address="$entry_hex" --stop-address="$stop_hex" "$bin" | awk -v bin="$bin" '
            /endbr64/ { a = 1 }
            /xor.*ebp, ebp/ { b = 1 }
            /cld/ { c = 1 }
            /mov.*rdi, rsp/ { d = 1 }
            /and.*rsp, -0x10/ { e = 1 }
            /ud2/ { f = 1 }
            END {
                if (!(a && b && c && d && e && f)) {
                    printf("ERROR: x86_64 _start sequence mismatch in %s\n", bin) > "/dev/stderr"
                    exit 1
                }
            }
        '

        { "$OBJDUMP" --dwarf=frames "$bin" 2>/dev/null || true; } | awk -v bin="$bin" '
            /DW_CFA_undefined: reg16/ { r16 = 1 }
            /DW_CFA_undefined: reg6/  { r6 = 1 }
            r16 && r6 { ok = 1; exit 0 }
            END {
                if (!ok) {
                    printf("ERROR: x86_64 .eh_frame CFI undefined rip/rbp missing in %s\n", bin) > "/dev/stderr"
                    exit 1
                }
            }
        '

        # 7. Verify baseline x86-64-v1 ISA purity across the entire disassembled binary.
        if "$OBJDUMP" -d --no-show-raw-insn --x86-asm-syntax=intel "$bin" \
            | sed -n 's/[[:space:]]*<[^>]*>$//; s/^ *[0-9a-fA-F]*:[[:space:]]*//p' \
            | grep -Eq '\b(ymm|zmm)[0-9]+\b|\b(vmov|vpxor|vpor|vpand|vpcmpeq|vpmin|vpmax|vpbroadcast|vpshuf|vzero|vfmadd)[a-z0-9]*\b|\b(popcnt|crc32|lzcnt|pshufb|palignr|pcmpeqq|pcmpistri|pcmpestrm|pcmpestri|pcmpistrm|roundps|roundpd|andn|bextr|bzhi|mulx|pdep|pext|rorx|sarx|shlx|shrx|movbe)\b'; then
            echo "ERROR: post-x86-64-v1 instruction or register found in baseline binary $bin" >&2
            exit 1
        fi
    else
        "$OBJDUMP" -d --start-address="$entry_hex" --stop-address="$stop_hex" "$bin" | awk -v bin="$bin" '
            /bti.*c/ { a = 1 }
            /mov.*x29, #0x0/ { b = 1 }
            /mov.*x30, #0x0/ { c = 1 }
            /mov.*x0, sp/ { d = 1 }
            /and.*sp, x0, #0xfffffffffffffff0/ { e = 1 }
            /udf.*#0x0/ { f = 1 }
            END {
                if (!(a && b && c && d && e && f)) {
                    printf("ERROR: aarch64 _start sequence mismatch in %s\n", bin) > "/dev/stderr"
                    exit 1
                }
            }
        '

        { "$OBJDUMP" --dwarf=frames "$bin" 2>/dev/null || true; } | awk -v bin="$bin" '
            /DW_CFA_undefined: reg30/ { r30 = 1 }
            /DW_CFA_undefined: reg29/ { r29 = 1 }
            r30 && r29 { ok = 1; exit 0 }
            END {
                if (!ok) {
                    printf("ERROR: aarch64 .eh_frame CFI undefined x30/x29 missing in %s\n", bin) > "/dev/stderr"
                    exit 1
                }
            }
        '
    fi
}

cargo build --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --tests --message-format=json > "$TMP_JSON_DIR/dbg.json"
cargo build --release --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --tests --message-format=json > "$TMP_JSON_DIR/rel.json"

SUITE_NAMES=(
    minimal_entry
    startup_and_mem
    entrypoint_abi_probe
    kernel_edge_runner
    alloc_suite
    collections_suite
    determinism_suite
)

PIDS=()
for name in "${SUITE_NAMES[@]}"; do
    x86_dbg="$(extract_test_bin "$TMP_JSON_DIR/dbg.json" "x86_64-unknown-linux-gnu" "$name")"
    x86_rel="$(extract_test_bin "$TMP_JSON_DIR/rel.json" "x86_64-unknown-linux-gnu" "$name")"
    arm_dbg="$(extract_test_bin "$TMP_JSON_DIR/dbg.json" "aarch64-unknown-linux-gnu" "$name")"
    arm_rel="$(extract_test_bin "$TMP_JSON_DIR/rel.json" "aarch64-unknown-linux-gnu" "$name")"

    verify_binary "$x86_dbg" "x86_64" &
    PIDS+=("$!")
    verify_binary "$x86_rel" "x86_64" &
    PIDS+=("$!")
    verify_binary "$arm_dbg" "aarch64" &
    PIDS+=("$!")
    verify_binary "$arm_rel" "aarch64" &
    PIDS+=("$!")
done

for pid in "${PIDS[@]}"; do
    wait "$pid"
done

echo "verify-elf ok ($((${#SUITE_NAMES[@]} * 4)) debug/release x86_64 + aarch64 binaries verified)"
