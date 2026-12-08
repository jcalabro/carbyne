#!/usr/bin/env bash
set -euo pipefail

# Executes a command inside a pinned Nix flake devShell (`.#<shell>`), caching
# `nix print-dev-env` in `target/.nix-env/` keyed by the SHA-256 of `flake.nix`,
# `flake.lock`, and `rust-toolchain.toml` (rooted against Nix GC via `--profile`).

if [[ $# -lt 3 ]]; then
    echo "usage: $0 <shell-name> <probe-binary> <command...>" >&2
    exit 1
fi

SHELL_NAME="$1"
PROBE_BIN="$2"
shift 2

# Fast path when already inside the target Nix devShell (e.g. CI `nix develop .#<shell>`).
if [[ "${UV_PYTHON:-}" == /nix/store/* ]]; then
    if [[ "$SHELL_NAME" == "qemu" ]]; then
        if [[ -n "${KERNEL_X86_6_1:-}" ]] && command -v "$PROBE_BIN" >/dev/null 2>&1; then
            exec "$@"
        fi
    elif [[ "$SHELL_NAME" == "crypto" ]]; then
        if [[ -n "${CARBYNE_OPENSSL_INCLUDE_DIR:-}" ]] && [[ -n "${CARBYNE_ARM64_VALGRIND_DIR:-}" ]] && command -v "$PROBE_BIN" >/dev/null 2>&1; then
            exec "$@"
        fi
    elif [[ "$SHELL_NAME" == "interop" ]]; then
        if [[ -n "${CARBYNE_INTEROP_SHELL:-}" ]] && command -v "$PROBE_BIN" >/dev/null 2>&1; then
            exec "$@"
        fi
    elif command -v "$PROBE_BIN" >/dev/null 2>&1; then
        exec "$@"
    fi
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="$ROOT_DIR/target/.nix-env"
mkdir -p "$CACHE_DIR"

ENV_FILE="$CACHE_DIR/${SHELL_NAME}.env"
HASH_FILE="$CACHE_DIR/${SHELL_NAME}.hash"
PROFILE_LINK="$CACHE_DIR/${SHELL_NAME}-profile"

INPUT_HASH="$(sha256sum \
    "$ROOT_DIR/flake.nix" \
    "$ROOT_DIR/flake.lock" \
    "$ROOT_DIR/rust-toolchain.toml" \
    | sha256sum | awk '{print $1}')"

refresh_cache() {
    local nix_bin
    nix_bin="$(command -v nix)"
    local tmp_env="$ENV_FILE.tmp.$$"
    (
        cd "$ROOT_DIR"
        env -i \
            HOME="${HOME:-/tmp}" \
            USER="${USER:-root}" \
            TMPDIR="${TMPDIR:-/tmp}" \
            PATH="$(dirname "$nix_bin"):/nix/var/nix/profiles/default/bin:/run/current-system/sw/bin:/usr/bin:/bin" \
            "$nix_bin" --extra-experimental-features 'nix-command flakes' \
            print-dev-env --no-write-lock-file --profile "$PROFILE_LINK" ".#$SHELL_NAME" \
            > "$tmp_env"
    )
    mv -f "$tmp_env" "$ENV_FILE"
    printf '%s\n' "$INPUT_HASH" > "$HASH_FILE"
}

if [[ ! -f "$ENV_FILE" || ! -f "$HASH_FILE" || "$(cat "$HASH_FILE")" != "$INPUT_HASH" ]]; then
    (
        flock 9
        if [[ ! -f "$ENV_FILE" || ! -f "$HASH_FILE" || "$(cat "$HASH_FILE")" != "$INPUT_HASH" ]]; then
            refresh_cache
        fi
    ) 9>"$CACHE_DIR/${SHELL_NAME}.lock"
fi

# Clear outer toolchain vars before loading the isolated Nix devShell environment.
unset RUST_SRC_PATH
# shellcheck disable=SC1090
source "$ENV_FILE"

if ! command -v "$PROBE_BIN" >/dev/null 2>&1; then
    refresh_cache
    unset RUST_SRC_PATH
    # shellcheck disable=SC1090
    source "$ENV_FILE"
fi

exec "$@"
