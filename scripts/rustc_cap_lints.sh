#!/usr/bin/env bash
# RUSTC_WRAPPER for `just mutants`:
# 1. Caps lints to warnings without setting RUSTFLAGS (preserving `.cargo/config.toml`).
# 2. On Linux (mold), caps linker threads to 1 per worker so parallel `cargo mutants -j N`
#    workers do not spawn N * nproc linker threads and thrash CPU/cache.
if [[ "$(uname -s)" == "Linux" ]]; then
    for arg in "$@"; do
        if [[ "$arg" == "--crate-name" ]]; then
            exec "$@" --cap-lints=warn -C link-arg=--threads=1
        fi
    done
fi
exec "$@" --cap-lints=warn
