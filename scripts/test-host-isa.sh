#!/usr/bin/env bash
set -euo pipefail

# Builds and natively executes `entrypoint_abi_probe` and `kernel_edge_runner` across
# every hardware ISA level supported by the current Linux host CPU without QEMU.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ARCH="$(uname -m)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rcore-host-isa.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

BASE_FLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C relocation-model=static -C panic=abort -C link-arg=-static -C link-arg=--no-dynamic-linker -C link-arg=--gc-sections -C link-arg=-z -C link-arg=noexecstack -C link-arg=-z -C link-arg=max-page-size=65536 -C link-arg=--build-id=none"

find_bin() {
    local dir="$1"
    local name="$2"
    find "$dir" -maxdepth 6 -name "${name}-*" -executable -type f -printf '%T@ %p\n' \
        | sort -nr | head -n 1 | cut -d' ' -f2-
}

run_isa_tier() {
    local triple="$1"
    local cpu="$2"
    local target_dir="$WORK_DIR/target-$cpu"

    echo "==> Testing native ISA tier: target=$triple target-cpu=$cpu"
    CARGO_TARGET_DIR="$target_dir" \
        RUSTFLAGS="$BASE_FLAGS -C target-cpu=$cpu" \
        cargo build --release --target "$triple" --test entrypoint_abi_probe --test kernel_edge_runner

    local probe edge out_probe out_edge
    probe="$(find_bin "$target_dir/$triple/release" entrypoint_abi_probe)"
    edge="$(find_bin "$target_dir/$triple/release" kernel_edge_runner)"

    out_probe="$(RCORE_EXPECT_ENV=ci_env RCORE_PROBE_VAR=ci_env RCORE_REQUIRE_ARG=ci_arg \
        "$probe" --expect-arg ci_arg)"
    [[ "$out_probe" == "entrypoint_abi_probe ok" ]]

    out_edge="$("$edge")"
    [[ "$out_edge" == "kernel_edge_runner ok" ]]
}

has_cpu_flags() {
    local flags_line="$1"
    shift
    for flag in "$@"; do
        if ! grep -qw "$flag" <<<"$flags_line"; then
            return 1
        fi
    done
    return 0
}

if [[ "$ARCH" == "x86_64" ]]; then
    FLAGS="$(grep -m1 '^flags' /proc/cpuinfo || true)"

    run_isa_tier "x86_64-unknown-linux-gnu" "x86-64"

    if has_cpu_flags "$FLAGS" sse4_2 popcnt cx16; then
        run_isa_tier "x86_64-unknown-linux-gnu" "x86-64-v2"
    fi

    if has_cpu_flags "$FLAGS" avx2 bmi1 bmi2 fma abm movbe; then
        run_isa_tier "x86_64-unknown-linux-gnu" "x86-64-v3"
    fi

    if has_cpu_flags "$FLAGS" avx512f avx512bw avx512cd avx512dq avx512vl; then
        run_isa_tier "x86_64-unknown-linux-gnu" "x86-64-v4"
    fi
elif [[ "$ARCH" == "aarch64" ]]; then
    FEATURES="$(grep -m1 '^Features' /proc/cpuinfo || true)"

    run_isa_tier "aarch64-unknown-linux-gnu" "generic"

    if has_cpu_flags "$FEATURES" atomics lrcpc; then
        run_isa_tier "aarch64-unknown-linux-gnu" "neoverse-n1"
    fi

    if has_cpu_flags "$FEATURES" atomics lrcpc sve2 bti; then
        run_isa_tier "aarch64-unknown-linux-gnu" "neoverse-n2"
    fi
else
    echo "Unsupported Linux architecture for test-host-isa: $ARCH" >&2
    exit 1
fi

echo "test-host-isa ok ($ARCH)"
