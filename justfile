host_target := arch() + "-unknown-linux-gnu"

# List available recipes
default:
    @just --list

# Build debug and release artifacts across supported Linux architectures
build:
    cargo build --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests
    cargo build --release --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests

# Run debug and release integration tests on the host architecture
test:
    cargo test --target {{host_target}} --tests
    cargo test --release --target {{host_target}} --tests

# Format all Rust and Python code
fmt:
    printf '%s\n' src/lib.rs src/bin/*.rs tests/*.rs benches/*.rs | xargs -P0 -n1 rustfmt
    bash ./scripts/with-nix-env.sh default ty ruff format scripts/*.py

# Check Rust and Python formatting without modifying files
fmt-check:
    printf '%s\n' src/lib.rs src/bin/*.rs tests/*.rs benches/*.rs | xargs -P0 -n1 rustfmt --check
    bash ./scripts/with-nix-env.sh default ty ruff format --check scripts/*.py

# Lint and typecheck all Rust and Python code with all warnings denied
lint:
    bash ./scripts/with-nix-env.sh default ty ruff check scripts/*.py
    bash ./scripts/with-nix-env.sh default ty ty check --include-scripts scripts/*.py
    cargo clippy --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests --benches -- -D warnings

# Statically verify ELF headers, ABI notes, W^X, CFI frames, and baseline ISA purity
verify-elf:
    bash ./scripts/with-nix-env.sh default ty uv run --no-project --script ./scripts/verify_elf.py

[private]
miri-inner:
    uv run --no-project --script ./scripts/run_miri.py

# Run Miri with strict provenance (Stacked & Tree Borrows) in parallel across test suites
miri:
    bash ./scripts/with-nix-env.sh miri cargo-miri just miri-inner

# Run full release allocator, collections, and determinism performance benchmarks
bench:
    RCORE_BENCH=full cargo test --release --target {{host_target}} --benches

# Build with full LTO + DWARF + frame pointers + ELF build-id and run runtime benchmarks for microscope
profile *args:
    RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C relocation-model=static -C panic=abort -C force-frame-pointers=yes -C link-arg=-static -C link-arg=--no-dynamic-linker -C link-arg=--gc-sections -C link-arg=-z -C link-arg=noexecstack -C link-arg=-z -C link-arg=max-page-size=65536 -C link-arg=--build-id=sha1" RCORE_BENCH=full cargo test --profile profiling --target {{host_target}} --bench rt_bench {{args}}

# Drive the deterministic multi-node x multi-shard simulator CLI from a single seed
sim *args:
    cargo run --release --target {{host_target}} --bin rcore_sim -- {{args}}

# Run full Nix-pinned QEMU hardware, kernel, and OS verification matrix
test-qemu:
    bash ./scripts/with-nix-env.sh qemu qemu-system-x86_64 uv run --no-project --script ./scripts/qemu_matrix.py

# Run all fast checks (format, lint, build, test, ELF verification)
check:
    #!/usr/bin/env bash
    set -euo pipefail
    just fmt-check &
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
