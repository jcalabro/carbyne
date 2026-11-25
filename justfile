# List available recipes
default:
    @just --list

# Build debug and release artifacts across supported Linux architectures
build:
    cargo build --target x86_64-unknown-linux-gnu --lib --tests
    cargo build --target aarch64-unknown-linux-gnu --lib --tests
    cargo build --release --target x86_64-unknown-linux-gnu --lib --tests
    cargo build --release --target aarch64-unknown-linux-gnu --lib --tests

# Run debug and release integration tests on the host architecture
test:
    cargo test --tests
    cargo test --release --tests

# Format all code
fmt:
    cargo fmt --all

# Check formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Run clippy with all lints denied across supported Linux architectures
lint:
    cargo clippy --target x86_64-unknown-linux-gnu --lib --tests -- -D warnings
    cargo clippy --target aarch64-unknown-linux-gnu --lib --tests -- -D warnings

# Statically verify ELF headers, ABI notes, W^X, CFI frames, and baseline ISA purity
verify-elf:
    bash ./scripts/verify-elf.sh

# Build and run native microarchitecture ISA tiers supported by the host CPU
test-isa:
    bash ./scripts/test-host-isa.sh

[private]
miri-inner:
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="cc" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="cc" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="" MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check" cargo miri test --test startup_and_mem --test minimal_entry

# Run Miri with strict provenance on startup stack and memory routines
miri:
    nix --extra-experimental-features 'nix-command flakes' develop --no-write-lock-file .#miri --command just miri-inner

# Run full Nix-pinned QEMU hardware, kernel, and OS verification matrix (local deep verification)
test-qemu:
    nix --extra-experimental-features 'nix-command flakes' develop --no-write-lock-file .#qemu --command bash ./scripts/qemu-matrix.sh

# Run all fast checks (format, lint, build, test, ELF verification)
check: fmt-check lint build test verify-elf

# Full CI suite for a native Linux runner (no QEMU required)
ci: check test-isa

# Remove build artifacts
clean:
    cargo clean
