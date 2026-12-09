# Carbyne 💠

[![CI](https://github.com/jcalabro/carbyne/actions/workflows/ci.yml/badge.svg)](https://github.com/jcalabro/carbyne/actions/workflows/ci.yml)
[![docs.rs](https://img.shields.io/docsrs/carbyne)](https://docs.rs/carbyne)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

[Carbyne](https://en.wikipedia.org/wiki/Carbyne) is a core library for rust designed for building high reliability, high performance software systems. It is:

- Opinionated
- Rigorously tested using a variety of techniques
- Batteries-included
- Very fast
- Easy to use, and hard to misuse

Its biggest influences are [TigerStyle](https://tigerstyle.dev/), [NASA's Power of Ten Rules](https://spinroot.com/gerard/pdf/P10.pdf), [FoundationDB](https://apple.github.io/foundationdb/#), and [Seastar](https://seastar.io/).

## Design

- Explicit bounds
  - Every loop, collection, buffer, and I/O queue has fixed bounds. Hitting a limit returns an error that must be handled.
- Static, up-front memory
  - Reserve and pre-fault memory once at startup, then carve arenas, scratch scopes, and pools. No global heap, no runtime allocation, and no page faults after init.
- No implicit behavior
  - Memory, clocks, timers, randomness, and I/O are passed in explicitly. No hidden globals, ambient clocks, thread-local RNGs, or magic macros.
- High assertion density
  - [invariant!](https://github.com/jcalabro/carbyne/blob/main/crates/carbyne-sys/src/invariant.rs) assertions and overflow checks stay on in release builds, trapping programmer bugs immediately instead of corrupting state.
- Rigorous error handling
  - Errors are not edge cases; they are handled exhaustively throughout the program.
- Batched, thread-per-core execution
  - Shards run pinned per core without cross-core locks, batching `io_uring` / `kqueue` completion I/O over `Lease`-owned, cancellation-safe DMA buffers.
- Deterministic simulation
  - Swap the OS runtime for `carbyne-sim` for full [DST](https://notes.eatonphil.com/2024-08-20-deterministic-simulation-testing.html): simulate multi-node clusters under partitions, packet loss, torn writes, and clock skew, replaying any failure from one seed.
- Zero dependencies and minimal unsafe
  - No `std`, no third-party crates, and no `libc` on Linux (`hosted` is available for `std`/iOS apps, and external crypto providers are optional). Safe modules forbid `unsafe`, and all unsafe code is verified under Miri.
- Tested and verified in depth
  - Swarm, fuzz, property, and deterministic simulation tests, Miri, a QEMU kernel/CPU matrix, binary ABI audits, and live protocol interop.

## Example

Pull in the umbrella `carbyne` crate with just the features you want, or depend on individual `carbyne-*` crates directly for faster builds.

```rust
#![no_std]
#![no_main]

use carbyne::alloc::MemoryMap;
use carbyne::prelude::*;
use carbyne::{ProcessArgs, write_stdout_all};

carbyne::entry!(main);

fn main(args: ProcessArgs) -> i32 {
    let Ok(mut map) = MemoryMap::new(1024 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok(mut msg) = arena.carve_str(128) else {
        return 1;
    };

    let _ = msg.try_push_str("hello from carbyne\n");
    let _ = write_stdout_all(msg.as_bytes());

    0
}
```

## Crates

Every crate in the workspace has API docs on docs.rs:

| Crate | Description |
| :--- | :--- |
| [carbyne](https://docs.rs/carbyne) | Umbrella facade and `prelude` |
| [carbyne-sys](https://docs.rs/carbyne-sys) | Entry point, syscalls, SIMD memory, and invariants |
| [carbyne-alloc](https://docs.rs/carbyne-alloc) | Pre-faulted `MemoryMap`, `Arena`, `Scratch`, and `Pool` |
| [carbyne-collections](https://docs.rs/carbyne-collections) | Fixed-capacity vecs, maps, B-trees, caches, and graphs |
| [carbyne-bytes](https://docs.rs/carbyne-bytes) | Byte builders, zero-copy readers, bit I/O, and bounded strings |
| [carbyne-math](https://docs.rs/carbyne-math) | Reproducible `libm`, `U256`/`U512`, `Decimal`, geometry, and graph algos |
| [carbyne-time](https://docs.rs/carbyne-time) | Typed time, explicit `Clock`, and `TimerWheel` |
| [carbyne-rand](https://docs.rs/carbyne-rand) | Seeded PRNGs and swarm distributions |
| [carbyne-path](https://docs.rs/carbyne-path) | NUL-free paths, `PathBuf`, and capability FS flags |
| [carbyne-hash](https://docs.rs/carbyne-hash) | Checksums, fast hashes, and consistent hashing |
| [carbyne-text](https://docs.rs/carbyne-text) | String search, UTF-8 validation, float codecs, and `SourceSpan` |
| [carbyne-encoding](https://docs.rs/carbyne-encoding) | Base/varint, JSON, TOML, YAML 1.2, CBOR, and CSV codecs |
| [carbyne-compress](https://docs.rs/carbyne-compress) | LZ4, Deflate/Gzip, Zstd, and USTAR/PAX tar |
| [carbyne-ops](https://docs.rs/carbyne-ops) | Histograms, OpenMetrics, rate limiters, backoff, and circuit breakers |
| [carbyne-debug](https://docs.rs/carbyne-debug) | Hexdump, diffs, and ELF64/DWARF viewer |
| [carbyne-cli](https://docs.rs/carbyne-cli) | Arg parser, SemVer, ANSI styling, tables/sparklines, and config |
| [carbyne-io](https://docs.rs/carbyne-io) | Batch completion I/O and `Lease`-owned DMA buffers |
| [carbyne-runtime](https://docs.rs/carbyne-runtime) | Thread-per-core executor, `io_uring`/`kqueue`, sync, threads, signals, and tracing |
| [carbyne-net](https://docs.rs/carbyne-net) | IP/socket addresses, CIDR prefixes, and `sockaddr` codecs |
| [carbyne-crypto](https://docs.rs/carbyne-crypto) | Constant-time classical and post-quantum cryptography |
| [carbyne-dns](https://docs.rs/carbyne-dns) | Async cached DNS stub resolver |
| [carbyne-tls](https://docs.rs/carbyne-tls) | Post-quantum TLS 1.3 and X.509 verifier |
| [carbyne-http](https://docs.rs/carbyne-http) | HTTP/1.0, HTTP/1.1, and HTTP/2 server, client, and router |
| [carbyne-storage](https://docs.rs/carbyne-storage) | Crash-safe checksummed WAL and atomic checkpoints |
| [carbyne-sim](https://docs.rs/carbyne-sim) | Deterministic cluster simulator, fault injection, and shrinker |

## Supported platforms

| Platform | Arch | Status | Notes |
| :--- | :--- | :--- | :--- |
| Linux | `x86_64`, `aarch64` | Supported | Direct syscalls, no `libc`, `io_uring` |
| macOS | `aarch64` | Supported | `libSystem`, `kqueue` |
| iOS | `aarch64` (physical device & simulator) | Supported | `kqueue`, `Carbyne.xcframework` |
| Windows | `x86_64` | Cross-compiled | Runtime backend planned |
| WebAssembly | `wasm32` | Cross-compiled | Runtime backend planned |

On Linux, binaries build as static-pie by default, so the kernel loads their code and static data at a random address on every run. `_start` applies the relocations itself, then makes the relocated pointer tables read-only. To build fixed-address binaries instead, pass `--config .cargo/no-pie.toml` to Cargo. For one debugging run, `setarch -R ./app` (or `gdb`) disables randomization without a rebuild.

## Development

All tools are pinned in [`flake.nix`](flake.nix) and run through the [`justfile`](justfile):

```sh
nix develop             # or, run `direnv allow .` once
just --list             # view all commands
just check              # fmt, lint, feature matrix, build, tests, ELF/Mach-O audits
just fast carbyne-http  # quick inner loop for one crate
just miri               # strict-provenance Miri (Stacked & Tree Borrows)
just kani               # Kani model checker over the unsafe core data structures
```

### Auditing the Kani proofs

Kani only proves what a harness asserts, and a harness that asserts too little passes
silently. `just kani-mutants` measures that: it applies a random sample of `cargo-mutants`
mutations to each file that has proofs and reports how many the proofs catch.

```sh
just kani-mutants                 # 24 mutants per file, 120 in total
just kani-mutants --per-file 4    # a quick look
```

It is extremely slow: 20 to 35 minutes for the default sample, with every core busy. It is not
part of `just check` or `just ci`, and should not be. Run it only when:

- you have added or substantially changed the proofs in a `src/proofs.rs`, or
- you have bumped the Kani version in `flake.nix`, or
- the proofs have gone a long time without finding anything and you want to know whether
  that is good news.

The last audit and how to read the result are in
[`plans/ADVANCED_TESTING.html`](plans/ADVANCED_TESTING.html), under step 3. The proofs caught
62% of the mutants that compiled. Most survivors are in code Kani cannot reach at its loop
bound, so a survivor is a prompt to look, not a failure.

## A Note on Crypto Libraries

[`carbyne-crypto`](https://docs.rs/carbyne-crypto) and [`carbyne-tls`](https://docs.rs/carbyne-tls) go through heavy in-house testing ([Wycheproof](https://github.com/C2SP/wycheproof), differential tests against [OpenSSL](https://www.openssl.org/)/[Go](https://pkg.go.dev/crypto)/[Python](https://docs.python.org/3/library/crypto.html), [Valgrind](https://valgrind.org/) [`ctgrind`](https://github.com/agl/ctgrind), [Dudect](https://github.com/oreparaz/dudect), fuzzing, and live interop), but they haven't had an independent third-party audit yet. Use them at your own risk. Their primary intended use-case at this time is for fast feedback loops during local development as well as fitting in to DST nicely.

If you need audited or FIPS cryptography, disable the `native` / `crypto-native` feature and supply your own backend via [`carbyne_crypto::CryptoProvider`](https://docs.rs/carbyne-crypto/latest/carbyne_crypto/trait.CryptoProvider.html). Ready-made adapters for [aws-lc-rs](https://github.com/aws/aws-lc-rs), [BoringSSL](https://github.com/cloudflare/boring), [OpenSSL](https://github.com/rust-openssl/rust-openssl), and [RustCrypto](https://github.com/RustCrypto) live in [`providers/carbyne-crypto-providers`](providers/carbyne-crypto-providers).

## Security Disclosures

If you discover or suspect any security issues, please send an email to security@microscope.dev. We will respond promptly. See SECURITY.md for more info.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
