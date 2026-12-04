host_target := arch() + "-unknown-linux-gnu"

# List available recipes
default:
    @just --list

# Build debug and release artifacts across supported Linux architectures
build:
    cargo build --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --tests
    cargo build --release --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --tests

# Run debug and release integration tests on the host architecture
test:
    cargo test --target {{host_target}} --tests
    cargo test --release --target {{host_target}} --tests

# Format all code
fmt:
    printf '%s\n' src/lib.rs tests/*.rs benches/*.rs | xargs -P0 -n1 rustfmt

# Check formatting without modifying files
fmt-check:
    printf '%s\n' src/lib.rs tests/*.rs benches/*.rs | xargs -P0 -n1 rustfmt --check

# Run clippy with all lints denied across supported Linux architectures
lint:
    cargo clippy --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --tests --benches -- -D warnings

# Statically verify ELF headers, ABI notes, W^X, CFI frames, and baseline ISA purity
verify-elf:
    bash ./scripts/verify-elf.sh

[private]
miri-inner:
    bash ./scripts/run-miri.sh

# Run Miri with strict provenance (Stacked & Tree Borrows) in parallel across test suites
miri:
    bash ./scripts/with-nix-env.sh miri cargo-miri just miri-inner

# Run full release allocator, collections, and determinism performance benchmarks
bench:
    RCORE_BENCH=full cargo test --release --target {{host_target}} --benches

# Run full Nix-pinned QEMU hardware, kernel, and OS verification matrix
test-qemu:
    bash ./scripts/with-nix-env.sh qemu qemu-system-x86_64 bash ./scripts/qemu-matrix.sh

# Run all fast checks (format, lint, build, test, ELF verification)
check:
    #!/usr/bin/env bash
    set -euo pipefail
    printf '%s\n' src/lib.rs tests/*.rs benches/*.rs | xargs -P0 -n1 rustfmt --check &
    fmt_pid=$!
    just lint
    just build
    just test
    just verify-elf
    wait "$fmt_pid"

# Run full local CI suite (checks, Miri, and QEMU matrix)
ci: check miri test-qemu

# Remove build artifacts
clean:
    cargo clean
