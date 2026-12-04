#!/usr/bin/env bash
set -euo pipefail

# Builds Miri test metadata once (`--no-run`) and executes all strict-provenance
# Stacked Borrows and Tree Borrows suites concurrently across CPU cores.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="cc"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=""
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="cc"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS=""
export CARGO_INCREMENTAL=0
unset RUST_SRC_PATH

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rcore-miri.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

MIRI_SYSROOT="$(cargo miri setup --print-sysroot)"
MIRI_BIN="$(command -v miri)"
CARGO_MIRI_BIN="$(command -v cargo-miri)"
export MIRI_SYSROOT
export RUSTC="$MIRI_BIN"

STACKED_SUITES=(
    minimal_entry
    startup_and_mem
    alloc_suite
    collections_suite
    determinism_suite
)

TREE_SUITES=(
    startup_and_mem
    alloc_suite
    collections_suite
    determinism_suite
)

BUILD_ARGS=()
for name in "${STACKED_SUITES[@]}"; do
    BUILD_ARGS+=(--test "$name")
done

MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check" \
    cargo miri test --no-run --message-format=json "${BUILD_ARGS[@]}" > "$TMP_DIR/build.json"

extract_miri_bin() {
    local name="$1"
    local bin
    bin="$(awk -v pat="\"name\":\"$name\"" '
        index($0, "\"reason\":\"compiler-artifact\"") && index($0, pat) {
            if (match($0, /"executable":"[^"]+"/)) {
                last = substr($0, RSTART + 14, RLENGTH - 15)
            }
        }
        END { if (last != "") print last }
    ' "$TMP_DIR/build.json")"
    if [[ -z "$bin" || ! -f "$bin" ]]; then
        echo "ERROR: failed to resolve Miri test launcher for '$name'" >&2
        exit 1
    fi
    printf '%s\n' "$bin"
}

declare -A BIN_PATH=()
for name in "${STACKED_SUITES[@]}"; do
    BIN_PATH["$name"]="$(extract_miri_bin "$name")"
done

MAX_JOBS="$(nproc 2>/dev/null || echo 4)"
ACTIVE_JOBS=0
JOB_LABELS=()
JOB_PIDS=()

launch_miri_job() {
    local idx="$1"
    local label="$2"
    local flags="$3"
    local bin="$4"

    if (( ACTIVE_JOBS >= MAX_JOBS )); then
        wait -n || true
        ACTIVE_JOBS=$((ACTIVE_JOBS - 1))
    fi

    (
        t0="$(date +%s%N)"
        if MIRIFLAGS="$flags" "$CARGO_MIRI_BIN" runner "$bin" >"$TMP_DIR/job-$idx.log" 2>&1; then
            t1="$(date +%s%N)"
            awk "BEGIN { printf \"%.0f\n\", ($t1 - $t0) / 1000000 }" > "$TMP_DIR/job-$idx.ms"
            touch "$TMP_DIR/job-$idx.ok"
        else
            exit 1
        fi
    ) &
    JOB_PIDS+=("$!")
    JOB_LABELS+=("$label")
    ACTIVE_JOBS=$((ACTIVE_JOBS + 1))
}

SB_FLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check"
TB_FLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-tree-borrows"

JOB_IDX=0
# Schedule longest suites first (`determinism_suite`, `collections_suite`, `alloc_suite`, `startup_and_mem`).
for name in determinism_suite collections_suite alloc_suite startup_and_mem; do
    launch_miri_job "$JOB_IDX" "stacked-borrows :: $name" "$SB_FLAGS" "${BIN_PATH[$name]}"
    JOB_IDX=$((JOB_IDX + 1))
    launch_miri_job "$JOB_IDX" "tree-borrows    :: $name" "$TB_FLAGS" "${BIN_PATH[$name]}"
    JOB_IDX=$((JOB_IDX + 1))
done
launch_miri_job "$JOB_IDX" "stacked-borrows :: minimal_entry" "$SB_FLAGS" "${BIN_PATH[minimal_entry]}"
JOB_IDX=$((JOB_IDX + 1))

for pid in "${JOB_PIDS[@]}"; do
    wait "$pid" || true
done

FAILED=0
for (( i = 0; i < JOB_IDX; i++ )); do
    if [[ -f "$TMP_DIR/job-$i.ok" ]]; then
        ms="$(cat "$TMP_DIR/job-$i.ms")"
        printf '  [MIRI PASS %5s ms] %s\n' "$ms" "${JOB_LABELS[$i]}"
    else
        FAILED=1
        printf '  [MIRI FAIL] %s\n' "${JOB_LABELS[$i]}" >&2
        cat "$TMP_DIR/job-$i.log" >&2 || true
    fi
done

if (( FAILED != 0 )); then
    exit 1
fi

printf 'miri ok (%d strict-provenance Stacked & Tree Borrows runs passed)\n' "$JOB_IDX"
