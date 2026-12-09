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
# The probe must come from the Nix store: a host binary of the same name (such as a
# rustup shim) does not mean the shell is loaded.
probe_in_nix_store() {
    local probe_path
    probe_path="$(command -v "$PROBE_BIN" 2>/dev/null)" || return 1
    [[ "$probe_path" == /nix/store/* ]]
}

fast_path_ready() {
    [[ "${UV_PYTHON:-}" == /nix/store/* ]] || return 1
    probe_in_nix_store || return 1
    if [[ "$SHELL_NAME" == "ios" ]]; then
        [[ -n "${CARBYNE_IOS_SHELL:-}" ]] || return 1
        return 0
    fi
    if [[ "$(uname -s)" == "Darwin" ]]; then
        [[ "${MACOSX_DEPLOYMENT_TARGET:-}" == "15.4" ]] || return 1
        [[ "${SDKROOT:-}" == /nix/store/* ]] || return 1
    fi
    return 0
}

if fast_path_ready; then
    if [[ "$SHELL_NAME" == "qemu" ]]; then
        if [[ -n "${KERNEL_X86_6_1:-}" ]]; then
            exec "$@"
        fi
    elif [[ "$SHELL_NAME" == "crypto" ]]; then
        if [[ -n "${CARBYNE_CRYPTO_SHELL:-}" ]]; then
            exec "$@"
        fi
    elif [[ "$SHELL_NAME" == "interop" ]]; then
        if [[ -n "${CARBYNE_INTEROP_SHELL:-}" ]]; then
            exec "$@"
        fi
    elif [[ "$SHELL_NAME" == "ios" ]]; then
        if [[ -n "${CARBYNE_IOS_SHELL:-}" ]]; then
            exec "$@"
        fi
    else
        exec "$@"
    fi
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="$ROOT_DIR/target/.nix-env"
mkdir -p "$CACHE_DIR"

ENV_FILE="$CACHE_DIR/${SHELL_NAME}.env"
HASH_FILE="$CACHE_DIR/${SHELL_NAME}.hash"
PROFILE_LINK="$CACHE_DIR/${SHELL_NAME}-profile"

hash_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}

INPUT_HASH="$(hash_sha256 \
    "$ROOT_DIR/flake.nix" \
    "$ROOT_DIR/flake.lock" \
    "$ROOT_DIR/rust-toolchain.toml" \
    | hash_sha256 | awk '{print $1}')"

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

cache_is_stale() {
    [[ ! -f "$ENV_FILE" || ! -f "$HASH_FILE" || "$(cat "$HASH_FILE")" != "$INPUT_HASH" ]]
}

# `mkdir` is the lock because `flock` does not exist on macOS. A lock whose owner has
# died is removed. The cache files are replaced atomically, so losing a race here only
# costs a redundant refresh.
LOCK_DIR="$CACHE_DIR/${SHELL_NAME}.lock.d"

acquire_lock() {
    local owner
    until mkdir "$LOCK_DIR" 2>/dev/null; do
        owner="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
        if [[ -n "$owner" ]] && ! kill -0 "$owner" 2>/dev/null; then
            rm -rf "$LOCK_DIR"
            continue
        fi
        sleep 0.2
    done
    printf '%s\n' "$$" > "$LOCK_DIR/pid"
    trap 'rm -rf "$LOCK_DIR"' EXIT
}

release_lock() {
    rm -rf "$LOCK_DIR"
    trap - EXIT
}

if cache_is_stale; then
    acquire_lock
    if cache_is_stale; then
        refresh_cache
    fi
    release_lock
fi

# `nix print-dev-env` emits Bash 4+ syntax (e.g. `;&` in `substituteStream`), which fails
# under macOS's `/bin/bash` 3.2. Re-exec through the devShell's pinned Nix bash when needed.
if (( BASH_VERSINFO[0] < 4 )); then
    NIX_BASH="$(awk -F"'" '/^BASH=/{print $2; exit}' "$ENV_FILE")"
    if [[ -n "$NIX_BASH" && -x "$NIX_BASH" ]]; then
        exec "$NIX_BASH" "$0" "$SHELL_NAME" "$PROBE_BIN" "$@"
    fi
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
