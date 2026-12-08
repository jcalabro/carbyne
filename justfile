host_target := arch() + "-unknown-linux-gnu"

# List available recipes
default:
    @just --list

# Tier 1 inner loop (~0.5-2.5s): clippy + host tests for a single crate
fast crate:
    bash ./scripts/with-nix-env.sh default mold cargo clippy -p {{crate}} --target {{host_target}} --lib --bins --tests --benches --examples -- -D warnings
    bash ./scripts/with-nix-env.sh default mold cargo test -p {{crate}} --target {{host_target}} --tests

# Tier 2 crate sign-off (~2-6s): dual-arch clippy + fast-opt tests + Stacked Borrows Miri on one crate
verify-crate crate:
    bash ./scripts/with-nix-env.sh default mold cargo clippy -p {{crate}} --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests --benches --examples -- -D warnings
    bash ./scripts/with-nix-env.sh default mold cargo test --profile fast-opt -p {{crate}} --target {{host_target}} --tests
    bash ./scripts/with-nix-env.sh miri cargo-miri uv run --no-project --script ./scripts/run_miri.py --sb-only --package {{crate}}

# Format only modified Rust files (<0.1s) for fast inner-loop commits
fmt-diff:
    git status --porcelain -- 'crates/*.rs' 'providers/*.rs' | awk '{print $NF}' | xargs -r rustfmt --edition 2024

# Verify umbrella crate compiles with --no-default-features and selective feature subsets
check-features:
    cargo check -p carbyne --no-default-features --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu
    cargo check -p carbyne --no-default-features --features alloc,collections,bytes --target {{host_target}}
    cargo check -p carbyne --no-default-features --features math,compress,crypto,ops,debug --target {{host_target}}
    cargo check -p carbyne --no-default-features --features crypto --target {{host_target}}
    cargo check -p carbyne --no-default-features --features dns --target {{host_target}}
    cargo check -p carbyne --no-default-features --features tls --target {{host_target}}
    cargo check -p carbyne --no-default-features --features http --target {{host_target}}
    cargo check -p carbyne --no-default-features --features storage --target {{host_target}}
    cargo check -p carbyne --no-default-features --features runtime --target {{host_target}}
    cargo check -p carbyne --no-default-features --features sim --target {{host_target}}
    cargo check -p carbyne-http --no-default-features --target {{host_target}}
    cargo check -p carbyne-sim --no-default-features --target {{host_target}}

# Build debug and release artifacts across supported Linux architectures
build:
    bash ./scripts/with-nix-env.sh default mold cargo build --workspace --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests
    bash ./scripts/with-nix-env.sh default mold cargo build --workspace --release --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests

# Run debug and release integration tests across the workspace on the host architecture
test:
    bash ./scripts/with-nix-env.sh default mold cargo test --workspace --target {{host_target}} --tests
    bash ./scripts/with-nix-env.sh default mold cargo test --workspace --release --target {{host_target}} --tests

# Format all Rust and Python code (single rustfmt invocation avoids parallel child-mod write races)
fmt:
    find crates providers -path '*/target' -prune -o -name '*.rs' -print0 | xargs -0 rustfmt --edition 2024
    bash ./scripts/with-nix-env.sh default ty ruff format scripts/*.py

# Check Rust and Python formatting without modifying files
fmt-check:
    find crates providers -path '*/target' -prune -o -name '*.rs' -print0 | xargs -0 -P0 -n4 rustfmt --edition 2024 --check
    bash ./scripts/with-nix-env.sh default ty ruff format --check scripts/*.py

# Lint and typecheck all Rust and Python code with all warnings denied
lint:
    #!/usr/bin/env bash
    set -euo pipefail
    bash ./scripts/with-nix-env.sh default ty ruff check scripts/*.py &
    ruff_pid=$!
    bash ./scripts/with-nix-env.sh default ty ty check --include-scripts scripts/*.py &
    ty_pid=$!
    cargo clippy --workspace --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --lib --bins --tests --benches --examples -- -D warnings
    wait "$ruff_pid"
    wait "$ty_pid"

# Lint each external crypto provider backend in providers/ with all warnings denied
lint-providers:
    #!/usr/bin/env bash
    set -euo pipefail
    for feature in aws-lc boring openssl rustcrypto; do
        bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo clippy --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features "$feature" --tests -- -D warnings
    done

# Statically verify ELF headers, ABI notes, W^X, CFI frames, and multi-version ISA purity
verify-elf:
    bash ./scripts/with-nix-env.sh default ty uv run --no-project --script ./scripts/verify_elf.py

# Run full 5-gate cryptography audit (Wycheproof, OpenSSL/Go/Python diff fuzz, Valgrind ctgrind, Dudect + ASM, zeroize)
verify-crypto:
    bash ./scripts/with-nix-env.sh crypto valgrind uv run --no-project --script ./scripts/verify_crypto.py

# Run 6-gate live TLS 1.3 & PQ HTTPS interop + constant-time + differential fuzz audit
verify-tls:
    bash ./scripts/with-nix-env.sh crypto valgrind uv run --no-project --script ./scripts/verify_tls.py

# Run structure-aware X.509 differential fuzzer (vs OpenSSL 3.5 & Go 1.27) + stateful TLS 1.3 fuzzer
fuzz-tls x509_iters="100000" tls_iters="100000" seed="0x52434f52455f465a":
    bash ./scripts/with-nix-env.sh crypto valgrind uv run --no-project --script ./scripts/fuzz_x509_tls.py --seed {{seed}} --x509-iters {{x509_iters}} --tls-iters {{tls_iters}}

# Run fast parallel Nix-pinned multi-tool interop suite (Node.js 24, Go 1.27, Python 3.14, OpenSSL 3.5, curl, dig)
verify-interop:
    bash ./scripts/with-nix-env.sh interop node uv run --no-project --script ./scripts/verify_interop.py

[private]
miri-inner *args="":
    uv run --no-project --script ./scripts/run_miri.py {{args}}

# Run Miri with strict provenance (Stacked & Tree Borrows) in parallel across workspace test suites
miri:
    bash ./scripts/with-nix-env.sh miri cargo-miri just miri-inner

# Fast workspace Miri pass (Stacked Borrows only across all crates, ~15-25s)
miri-fast:
    bash ./scripts/with-nix-env.sh miri cargo-miri uv run --no-project --script ./scripts/run_miri.py --sb-only

# Run full release performance benchmarks across the workspace
bench:
    bash ./scripts/with-nix-env.sh default mold env CARBYNE_BENCH=full cargo test --workspace --release --target {{host_target}} --benches

# Build with full LTO + DWARF + frame pointers + ELF build-id and run or microscope-record a benchmark
[positional-arguments]
profile *args:
    bash ./scripts/with-nix-env.sh default mold uv run --no-project --script ./scripts/profile_bench.py "$@"

# Drive the deterministic multi-node x multi-shard simulator CLI from a single seed
sim *args:
    bash ./scripts/with-nix-env.sh default mold cargo run --release -p carbyne-sim --target {{host_target}} --bin carbyne_sim -- {{args}}

# Run full Nix-pinned QEMU hardware, kernel, and OS verification matrix
test-qemu *args="":
    bash ./scripts/with-nix-env.sh qemu qemu-system-x86_64 uv run --no-project --script ./scripts/qemu_matrix.py {{args}}

# Test external crypto provider adapters (aws-lc-rs, boring, rustcrypto, openssl) in providers/
test-providers:
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features aws-lc -- --nocapture
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features boring -- --nocapture
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features openssl -- --nocapture
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features rustcrypto -- --nocapture

# Run all fast checks (format, lint, provider lint, features, build, test, ELF verification)
check:
    #!/usr/bin/env bash
    set -euo pipefail
    just fmt-check &
    fmt_pid=$!
    just lint
    just lint-providers
    just check-features
    just build
    just test
    just verify-elf
    wait "$fmt_pid"

# Run full local CI suite (checks, 5-gate crypto audit, 5-gate TLS audit, multi-tool interop, Miri, and QEMU matrix)
ci: check verify-crypto verify-tls verify-interop miri test-qemu

# Dry-run packaging and publishing every workspace crate to crates.io in dependency order
publish-dry-run:
    bash ./scripts/with-nix-env.sh default mold cargo publish --workspace --dry-run

# Publish every workspace crate to crates.io in dependency order
publish:
    bash ./scripts/with-nix-env.sh default mold cargo publish --workspace

# Remove build artifacts
clean:
    cargo clean
