host_target := if os() == "macos" {
    arch() + "-apple-darwin"
} else {
    arch() + "-unknown-linux-gnu"
}
linker_probe := if os() == "macos" { "clang" } else { "mold" }
crypto_probe := if os() == "macos" { "openssl" } else { "valgrind" }
check_targets := if os() == "macos" {
    "--target " + host_target
} else {
    "--target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu"
}

# List available recipes
default:
    @just --list

# Tier 1 inner loop (~0.5-2.5s): clippy + host tests for a single crate
fast crate:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy -p {{crate}} --target {{host_target}} --lib --bins --tests --benches --examples -- -D warnings
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test -p {{crate}} --target {{host_target}} --tests

# Tier 2 crate sign-off (~2-6s): clippy + fast-opt tests + Stacked Borrows Miri on one crate
verify-crate crate:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy -p {{crate}} {{check_targets}} --lib --bins --tests --benches --examples -- -D warnings
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test --profile fast-opt -p {{crate}} --target {{host_target}} --tests
    bash ./scripts/with-nix-env.sh miri cargo-miri uv run --no-project --script ./scripts/run_miri.py --sb-only --package {{crate}}

# Format only modified Rust files (<0.1s) for fast inner-loop commits
fmt-diff:
    bash ./scripts/with-nix-env.sh default rustfmt bash -euo pipefail -c "git status --porcelain -- 'crates/*.rs' 'providers/*.rs' 'tools/*.rs' | awk '{print \$NF}' | xargs -r rustfmt --edition 2024"

# Verify umbrella crate compiles with --no-default-features and selective feature subsets
check-features:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features {{check_targets}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features alloc,collections,bytes --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features math,compress,crypto,ops,debug --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features crypto --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features dns --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features tls --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features http --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features storage --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features runtime --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --no-default-features --features sim --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --lib --features hosted {{check_targets}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne --lib --no-default-features --features runtime,hosted --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne-http --no-default-features --target {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo check -p carbyne-sim --no-default-features --target {{host_target}}

# Lint and test the `mem-ledger` feature, which the default recipes build switched off (`just miri` covers it under Miri)
check-mem-ledger:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy --workspace --features carbyne-alloc/mem-ledger --target {{host_target}} --lib --bins --tests --benches --examples -- -D warnings
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test -p carbyne-alloc -p carbyne-io -p carbyne-runtime -p carbyne-http -p carbyne-sim --features carbyne-alloc/mem-ledger --target {{host_target}} --tests

# Summarize a mem-ledger JSON Lines file (from `carbyne_http_server --mem-ledger PATH` or `carbyne_sim --flagship --mem-ledger`)
mem-ledger-report file:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/mem_ledger_report.py {{file}}

# Cross-check all 25 workspace crates across all 7 target triples (plus full Linux/macOS test targets) with warnings denied
check-cross:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy --workspace --lib --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --target aarch64-apple-darwin --target aarch64-apple-ios-sim --target aarch64-apple-ios --target x86_64-pc-windows-msvc --target wasm32-unknown-unknown -- -D warnings
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy --workspace --lib --bins --tests --benches --examples --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --target aarch64-apple-darwin -- -D warnings

# Build debug and release artifacts across supported host OS architectures
build:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo build --workspace {{check_targets}} --lib --bins --tests
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo build --workspace --release {{check_targets}} --lib --bins --tests

# Run debug and release integration tests across the workspace on the host architecture
test:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test --workspace --target {{host_target}} --tests
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test --workspace --release --target {{host_target}} --tests

# Format all Rust and Python code (single rustfmt invocation avoids parallel child-mod write races)
fmt:
    bash ./scripts/with-nix-env.sh default rustfmt bash -euo pipefail -c "find crates providers tools -path '*/target' -prune -o -name '*.rs' -print0 | xargs -0 rustfmt --edition 2024"
    bash ./scripts/with-nix-env.sh default ty ruff format scripts/*.py

# Check Rust and Python formatting without modifying files
fmt-check:
    bash ./scripts/with-nix-env.sh default rustfmt bash -euo pipefail -c "find crates providers tools -path '*/target' -prune -o -name '*.rs' -print0 | xargs -0 -P0 -n4 rustfmt --edition 2024 --check"
    bash ./scripts/with-nix-env.sh default ty ruff format --check scripts/*.py

# Lint and typecheck all Rust and Python code with all warnings denied
lint:
    #!/usr/bin/env bash
    set -euo pipefail
    if grep -rnE '\bErrno\b|carbyne_sys::sys\b' crates --exclude-dir=carbyne-sys; then
        echo "ERROR: Errno and carbyne_sys::sys are forbidden outside crates/carbyne-sys/" >&2
        exit 1
    fi
    if find crates -mindepth 2 -maxdepth 2 -name src ! -path 'crates/carbyne-sys/src' -print0 \
        | xargs -0 grep -rnE 'target_(os|vendor|family)' --exclude='platform.rs' --exclude-dir=bin; then
        echo "ERROR: target_os/target_vendor/target_family cfgs outside crates/carbyne-sys/src/ are only permitted in per-crate src/platform.rs" >&2
        exit 1
    fi
    if grep -rnE 'target_(os|vendor|arch|pointer_width)' crates/carbyne-sim/src --exclude='platform.rs'; then
        echo "ERROR: target cfg attributes in crates/carbyne-sim/src/ are only permitted in platform.rs" >&2
        exit 1
    fi
    bash ./scripts/with-nix-env.sh default ty ruff check scripts/*.py &
    ruff_pid=$!
    bash ./scripts/with-nix-env.sh default ty ty check --include-scripts scripts/*.py &
    ty_pid=$!
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy --workspace {{check_targets}} --lib --bins --tests --benches --examples -- -D warnings
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/verify_compile_fail.py
    wait "$ruff_pid"
    wait "$ty_pid"

# Verify compile-fail negative tests for absent target APIs (§4.14)
verify-compile-fail:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/verify_compile_fail.py

# Verify Darwin FFI constants, struct layouts, variadic prototypes, and 15.4 availability floor
verify-darwin-abi:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/verify_darwin_abi.py

# Verify iOS device (iphoneos) and simulator (iphonesimulator) FFI ABI against pinned Xcode SDKs (18.4 floor)
verify-ios-abi:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/verify_darwin_abi.py --sdk all-ios

# Package and audit Carbyne.xcframework (aarch64-apple-ios + aarch64-apple-ios-sim + PrivacyInfo.xcprivacy)
build-xcframework *args="":
    bash ./scripts/with-nix-env.sh ios carbyne-ios-sim-clang uv run --no-project --script ./scripts/build_xcframework.py {{args}}

# Build, Mach-O audit, and run all iOS-applicable workspace suites + C .xcframework host smoke via simctl
test-ios-sim *args="":
    bash ./scripts/with-nix-env.sh ios carbyne-ios-sim-clang uv run --no-project --script ./scripts/ios_sim.py {{args}}

# Statically verify Mach-O headers, LC_BUILD_VERSION 15.4, public imports, zero svc/x18, and codesign
verify-macho:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/verify_macho.py

# Verify zero steady-state libSystem malloc calls on Darwin via libmalloc's malloc_logger
verify-heap-quiet:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test -p carbyne --release --test darwin_heap_quiet --target {{host_target}}

# Lint each external crypto provider backend in providers/ with all warnings denied (slow: builds aws-lc and BoringSSL)
lint-providers:
    #!/usr/bin/env bash
    set -euo pipefail
    for feature in aws-lc boring openssl rustcrypto; do
        bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo clippy --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features "$feature" --tests -- -D warnings
    done

# Statically verify ELF headers, ABI notes, W^X, CFI frames, and multi-version ISA purity
verify-elf *args="":
    bash ./scripts/with-nix-env.sh default ty uv run --no-project --script ./scripts/verify_elf.py {{args}}

# Build, test, and ELF-verify the opt-out fixed-address (non-PIE) build from .cargo/no-pie.toml
check-no-pie:
    bash ./scripts/with-nix-env.sh default mold cargo test --config .cargo/no-pie.toml --target-dir target/no-pie --workspace --target {{host_target}} --tests
    bash ./scripts/with-nix-env.sh default mold cargo test --config .cargo/no-pie.toml --target-dir target/no-pie --workspace --release --target {{host_target}} --tests
    just verify-elf --no-pie

# Run full cryptography audit (5-gate dual-ISA on Linux; 4-gate + Arm64 FEAT_DIT on macOS)
verify-crypto:
    bash ./scripts/with-nix-env.sh crypto {{crypto_probe}} uv run --no-project --script ./scripts/verify_crypto.py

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

# Run mutation testing on a single crate (defaults to 8 jobs; override with `-j N` or `CARGO_MUTANTS_JOBS`)
# For fast (<30s) targeted runs on large crates, pass `-f src/<file>.rs` or use `just mutants-diff`.
mutants crate *args="":
    #!/usr/bin/env bash
    set -euo pipefail
    extra_pkgs=()
    # Pass target selection via `-C` (`--cargo-arg`) so BOTH `cargo test --no-run` (build)
    # and `cargo test` (run) skip compiling/linking unrelated binaries, examples, and OS suites.
    cargo_test_target=(-C --tests)
    case "{{crate}}" in
        # `ledger.rs` is only compiled with `mem-ledger`.
        carbyne-alloc) cargo_test_target+=(-C --features -C mem-ledger) ;;
        carbyne-collections) extra_pkgs=(--test-package carbyne-collections --test-package carbyne-bytes) ;;
        carbyne-time) extra_pkgs=(--test-package carbyne-rand) ;;
        carbyne-crypto) cargo_test_target=(-C --test -C crypto_suite) ;;
        carbyne-dns) cargo_test_target=(-C --test -C dns_suite) ;;
        carbyne-http) cargo_test_target=(-C --test -C http_suite) ;;
        carbyne-tls) cargo_test_target=(-C --test -C tls_suite) ;;
        carbyne-storage) cargo_test_target=(-C --test -C storage_suite) ;;
        carbyne-runtime) cargo_test_target=(-C --test -C rt_executor_suite -C --test -C domain_suite -C --test -C smp_suite) ;;
        carbyne-sim) cargo_test_target=(-C --test -C sim_suite -C --test -C rt_conformance_suite -C --test -C storage_dst_suite) ;;
    esac
    exec bash ./scripts/with-nix-env.sh default cargo-mutants \
        env RUSTC_WRAPPER={{justfile_directory()}}/scripts/rustc_cap_lints.sh \
        CARGO_MUTANTS_JOBS="${CARGO_MUTANTS_JOBS:-8}" \
        cargo mutants -p {{crate}} "${extra_pkgs[@]}" "${cargo_test_target[@]}" \
        -C --target -C {{host_target}} \
        --build-timeout 30 --minimum-test-timeout 3 --timeout-multiplier 4 {{args}}

# Fast inner-loop mutation testing: mutate only lines changed in `git diff` against `base` (default: HEAD)
mutants-diff base="HEAD" *args="":
    #!/usr/bin/env bash
    set -euo pipefail
    if git diff --quiet {{base}} -- crates/; then
        echo "No changes in crates/ against {{base}}."
        exit 0
    fi
    diff_file="$(mktemp)"
    trap 'rm -f "$diff_file"' EXIT
    status=0
    # carbyne-alloc runs on its own so that `ledger.rs`, which needs `mem-ledger`, is compiled.
    for pass in alloc rest; do
        case "$pass" in
            alloc) paths=(crates/carbyne-alloc); extra=(-p carbyne-alloc -C --features -C mem-ledger) ;;
            rest) paths=(crates/ ':(exclude)crates/carbyne-alloc'); extra=() ;;
        esac
        git diff {{base}} -- "${paths[@]}" > "$diff_file"
        [[ -s "$diff_file" ]] || continue
        bash ./scripts/with-nix-env.sh default cargo-mutants \
            env RUSTC_WRAPPER={{justfile_directory()}}/scripts/rustc_cap_lints.sh \
            CARGO_MUTANTS_JOBS="${CARGO_MUTANTS_JOBS:-8}" \
            cargo mutants --in-diff "$diff_file" -C --tests "${extra[@]}" \
            -C --target -C {{host_target}} \
            --build-timeout 30 --minimum-test-timeout 3 --timeout-multiplier 4 {{args}} || status=$?
    done
    exit "$status"

# Explore the runtime's lock-free code under every schedule (SC and weak memory), after testing the explorer itself
explore *args="":
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo clippy -p carbyne-sys -p carbyne-io -p carbyne-runtime -p carbyne-sim --features explore --target {{host_target}} --lib --test explore_model_suite --test explore_suite -- -D warnings
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test --profile fast-opt -p carbyne-sim --features explore --test explore_model_suite --target {{host_target}} -- --nocapture
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/verify_explore_fatal.py {{host_target}}
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo test --profile fast-opt -p carbyne-sim --features explore --test explore_suite --target {{host_target}} -- --nocapture {{args}}
    bash ./scripts/with-nix-env.sh miri cargo-miri uv run --no-project --script ./scripts/run_miri.py --package carbyne-sim --features explore --suite explore_model_suite

# Run property test suites continuously with fresh seeds for a chosen duration (e.g. `just soak 30s` or `just soak 5m carbyne-collections`)
soak duration="60s" *args="":
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/soak.py --target {{host_target}} {{duration}} {{args}}

# Run Miri with strict provenance (Stacked & Tree Borrows) in parallel across workspace test suites
miri:
    bash ./scripts/with-nix-env.sh miri cargo-miri just miri-inner
    bash ./scripts/with-nix-env.sh miri cargo-miri just miri-inner --package carbyne-alloc --features mem-ledger

# Fast workspace Miri pass (Stacked Borrows only across all crates, ~15-25s)
miri-fast:
    bash ./scripts/with-nix-env.sh miri cargo-miri uv run --no-project --script ./scripts/run_miri.py --sb-only

# Run full release performance benchmarks across the workspace
bench:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} env CARBYNE_BENCH=full cargo test --workspace --release --target {{host_target}} --benches

# Build with full LTO + DWARF + frame pointers + ELF build-id and run or microscope-record a benchmark
[positional-arguments]
profile *args:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} uv run --no-project --script ./scripts/profile_bench.py "$@"

# Drive the deterministic multi-node x multi-shard simulator CLI from a single seed
sim *args:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo run --release -p carbyne-sim --target {{host_target}} --bin carbyne_sim -- {{args}}

# Run full Nix-pinned QEMU hardware, kernel, and OS verification matrix
test-qemu *args="":
    bash ./scripts/with-nix-env.sh qemu qemu-system-x86_64 uv run --no-project --script ./scripts/qemu_matrix.py {{args}}

# Test external crypto provider adapters (aws-lc-rs, boring, rustcrypto, openssl) in providers/
test-providers:
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features aws-lc -- --nocapture
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features boring -- --nocapture
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features openssl -- --nocapture
    bash ./scripts/with-nix-env.sh providers cmake env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS="" cargo test --manifest-path providers/carbyne-crypto-providers/Cargo.toml --features rustcrypto -- --nocapture

# Run all fast checks (format, lint, features, build, test, and ELF/Mach-O + ABI + heap-quiet gates)
check:
    #!/usr/bin/env bash
    set -euo pipefail
    just fmt-check &
    fmt_pid=$!
    just lint
    just check-features
    just check-mem-ledger
    just build
    just test
    if [[ "{{os()}}" == "linux" ]]; then
        just verify-elf
    elif [[ "{{os()}}" == "macos" ]]; then
        just verify-darwin-abi
        just verify-macho
        just verify-heap-quiet
    fi
    wait "$fmt_pid"

# Run the startup and relocation tests linked with lld instead of mold, in static-pie and non-PIE mode
check-lld:
    bash ./scripts/with-nix-env.sh default ld.lld cargo test --config 'target.{{host_target}}.linker="ld.lld"' --target-dir target/lld -p carbyne-sys -p carbyne --target {{host_target}} --tests
    bash ./scripts/with-nix-env.sh default ld.lld cargo test --config .cargo/no-pie.toml --config 'target.{{host_target}}.linker="ld.lld"' --target-dir target/lld-no-pie -p carbyne-sys -p carbyne --target {{host_target}} --tests

# Run full local CI suite (checks, explore, non-PIE checks, lld link checks, 5-gate crypto audit, 5-gate TLS audit, multi-tool interop, Miri, and QEMU matrix)
ci: check explore check-no-pie check-lld verify-crypto verify-tls verify-interop miri test-qemu

# Dry-run packaging and publishing every workspace crate to crates.io in dependency order
publish-dry-run:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo publish --workspace --dry-run

# Publish every workspace crate to crates.io in dependency order
publish:
    bash ./scripts/with-nix-env.sh default {{linker_probe}} cargo publish --workspace

# Remove build artifacts
clean:
    cargo clean
