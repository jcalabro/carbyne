# List available recipes
default:
    @just --list

# Build the library and tests
build:
    cargo build --lib --tests

# Run integration tests
test:
    cargo test --tests

# Format all code
fmt:
    cargo fmt --all

# Check formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Run clippy with all lints denied
lint:
    cargo clippy --lib --tests -- -D warnings

# Run all checks (format, lint, build, test)
check: fmt-check lint build test

# Remove build artifacts
clean:
    cargo clean
