# carbyne

In this repo, we are building our own brand new `no_std` `no_main` rust "core" standard library that we will largely use instead of the normal rust standard library. This will be relied on by millions of other lines of code, so it's extremely important that we do a very good job. We seek global maximums in software quality in the idiom in which we right, and do not settle for lesser results. We always consider the entire scope of the project, avoiding local reasoning and band-aid patches.

here's my high level values for the project:

- rigor
- safety
- testability
- performance
- small in size/scope
- correct by construction
- exceptionally well tested using a variety of techniques
- no implicit behavior
- easy to use

And some of the more concrete ideas I have are:

- No usage of the normal rust standard library code at all
- Allow for simple substitution of our own main function that we provide
- Ensure that code explicitly says what it does with minimal magic
- Minimal macros (only dead-simple ones, and even then, very few of those)
- Ship for many platforms (linux to start, but soon after we'll do at least macos, windows, and wasm)
- No usage of libc at all (on linux at least), we'll ship fully static by default and implement our own syscall tables
- All compiler, linter, and formatter settings are cranked up to the maximum
- No usage of external libraries, we'll write everything ourselves (we can use development only dependencies such as miri though)
- Absolutely minimal usage of unsafe. All unsafe must be heavily tested under miri
- We use a nix flake for our local environment and pin all our tools for reproducible builds and don't rely on the host system at all
- We require all memory allocation to be explicit rather than implicit. The common pattern is that the programmer reserves all their memory up front once and pre-faults it to map it in, then they never free, and instead their application divides up that pool as the user desires. It's not a requirement that they use only one pool, but it should indeed be the default pattern
- We prefer batch operations to single operations (ie allocation should return a bunch of items in the common case)
- We have an async runtime ourselves that is based on the latest and greatest kernel APIs (ie io_uring on linux) and build it in such a way that we can fully swap it out for a deterministic simulation tester (like tigerbeetle and foundationdb). All IO must be accounted for and must be fully deterministically simulatable under test from an input seed (network, disk, time, locks, etc.)
- We test our library using a variety of techniques (at least integration tests, e2e user acceptance tests, fuzz tests, property tests, swarm tests, miri, and performance benchmarks). We use unit tests every so often, but sparingly
- We keep our commenting very simple and free of LLM-slop language. Comments should explain complex behavior at a high level, not state the obvious, and they should be very short

## Running commands

Every tool is pinned in the Nix flake, and agent shells do not load direnv, so the tools on `PATH` are the wrong versions. Run project commands inside the flake's dev shell with `scripts/with-nix-env.sh <shell> <probe-binary> <command...>`:

- `bash ./scripts/with-nix-env.sh default just just check` runs all fast checks; CI runs the same recipe.
- `bash ./scripts/with-nix-env.sh default just just fast <crate>` is the inner loop for one crate, and `just verify-crate <crate>` signs a crate off.
- `bash ./scripts/with-nix-env.sh default just just verify-crypto` runs the full 5-gate `carbyne-crypto` audit (Wycheproof, OpenSSL/Go/Python differential tests, Valgrind `ctgrind`, Dudect, `llvm-objdump`, zeroize).
- `just verify-crypto`, `just miri`, `just kani`, and `just test-qemu` load their own pinned Nix dev shells (`crypto`, `miri`, `kani`, `qemu`); run them through the `default` shell (or directly inside their dev shell).

Note on `[profile.release]` `overflow-checks = true`: in constant-time code operating on secrets, use `wrapping_add` / `wrapping_sub` / `wrapping_mul` on bounded limb arithmetic so LLVM does not emit secret-dependent `jo` overflow-check branches (enforced by `ctgrind` in `just verify-crypto`).

Run `just --list` inside the dev shell for every recipe.

## Testing and verification

- Integration suites: `just test` (one suite per crate, `harness = false`).
- Miri: `just miri` (Stacked and Tree Borrows), `just miri-fast`.
- Deterministic simulation: `just sim` (seeded, swarm faults, shrinking).
- Crypto: `just verify-crypto`; TLS: `just verify-tls`, `just fuzz-tls`.
- Other kernels and ABIs: `just test-qemu`, `just verify-elf`, `just verify-macho`.
- Memory ledger (`mem-ledger` feature, off by default): `just check-mem-ledger` gates it; `carbyne_http_server --mem-ledger PATH` and `carbyne_sim --flagship --mem-ledger` write JSON Lines snapshots of every arena, scratch, and pool; `just mem-ledger-report <file>` summarizes one.
- Mutation testing: `just mutants <crate> [-f <file>]` (per-crate or per-file), `just mutants-diff` (fast diff-only).
- Kani: `just kani [crate]` (all inputs up to a small bound, unsafe code; about a minute). Harnesses live in each crate's `src/proofs.rs` behind `cfg(kani)`. `just kani-mutants [per_file]` audits them: it applies random mutations to the proved files and reports how many the proofs catch. It takes 20-35 minutes with every core busy and is not part of `just check` or `just ci`; run it only after changing proofs or bumping Kani.
- Property tests: shared `carbyne-prop` harness, replay from the printed seed; `just soak [duration] [crates...]`.

See [plans/ADVANCED_TESTING.html](plans/ADVANCED_TESTING.html) for what each one is for.
