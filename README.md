# carbyne

[![CI](https://github.com/jcalabro/carbyne/actions/workflows/ci.yml/badge.svg)](https://github.com/jcalabro/carbyne/actions/workflows/ci.yml)
[![docs.rs](https://img.shields.io/docsrs/carbyne)](https://docs.rs/carbyne)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A freestanding, zero-dependency `#![no_std]` / `#![no_main]` Rust core library and deterministic async runtime.

Most Rust programs quietly lean on `std`, `libc`, a global heap, and a few hundred transitive crates. `carbyne` is what happens when you toss all of that out and build from the kernel up: direct syscalls on Linux, explicit up-front memory, and an async runtime you can swap out for a deterministic simulator.

We're writing it because hidden behavior is where the nastiest systems bugs live. When memory, time, randomness, and I/O are all explicit, binaries stay lean, latency stays flat, and a 1-in-a-million distributed bug turns into a single `u64` seed you can replay on your laptop.

## How it works

- **Reserve memory once, skip the hidden heap.** Grab a pre-faulted `MemoryMap` (with hardware guard pages) at startup, then carve `Arena`s, `Scratch` scopes, fixed-slot `Pool`s, and fixed-capacity collections out of it. Once you're running, there's no surprise `malloc` and no runtime page-fault jitter.
- **Same code in production and simulation.** `carbyne-runtime` is a thread-per-core cooperative executor running on `io_uring` (Linux) or `kqueue` (macOS/iOS). Swap the OS reactor for `carbyne-sim` to run multi-node, multi-shard clusters under injected partitions, packet loss, torn disk writes, and clock skew — all reproducible from one seed.
- **Standalone by default, embeddable when needed.** Drop in `carbyne::entry!(main);` for a freestanding `#![no_main]` binary (fully static with zero `libc` on Linux), or enable the `hosted` feature to use `carbyne` inside an existing `std` or iOS app.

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
| [carbyne](https://docs.rs/carbyne) | Feature-gated umbrella crate and `prelude` re-exporting the workspace. |
| [carbyne-sys](https://docs.rs/carbyne-sys) | `#![no_main]` entry, syscalls, SIMD memory primitives, `CpuFeatures`, and invariants. |
| [carbyne-alloc](https://docs.rs/carbyne-alloc) | Pre-faulted `MemoryMap`, `Arena`, `Scratch`, `Pool`, `Lease`, `Align`, and `Zeroable`. |
| [carbyne-collections](https://docs.rs/carbyne-collections) | Fixed-capacity collections (`FixedVec`, `FixedTable`, `BTreeMap`, `RingBuf`, `SlotMap`, caches, graphs). |
| [carbyne-bytes](https://docs.rs/carbyne-bytes) | Bounds-checked `ByteBuf`, zero-copy `ByteReader`, bit I/O, and bounded UTF-8 strings. |
| [carbyne-math](https://docs.rs/carbyne-math) | Bit-reproducible `no_std` `libm`, `U256`/`U512`, exact `Decimal`, geometry/color, sorting and graph algos. |
| [carbyne-time](https://docs.rs/carbyne-time) | Strongly typed time primitives, explicit `Clock` capability, and arena-backed `TimerWheel`. |
| [carbyne-rand](https://docs.rs/carbyne-rand) | Explicit seeded PRNGs and swarm testing distributions. |
| [carbyne-path](https://docs.rs/carbyne-path) | Zero-allocation NUL-free paths, `PathBuf`, and capability filesystem flags. |
| [carbyne-hash](https://docs.rs/carbyne-hash) | Hardware-dispatched checksums (CRC32C, etc.), fast hashes, and consistent hashing. |
| [carbyne-text](https://docs.rs/carbyne-text) | Zero-allocation string utilities, SIMD search, UTF-8 validation, float codecs, and `SourceSpan`. |
| [carbyne-encoding](https://docs.rs/carbyne-encoding) | Zero-allocation binary-to-text, varints, JSON, TOML, YAML 1.2, CBOR, and CSV codecs. |
| [carbyne-compress](https://docs.rs/carbyne-compress) | Caller-workspace LZ4, Deflate/Zlib/Gzip, Zstd, and path-safe USTAR/PAX tar archives. |
| [carbyne-ops](https://docs.rs/carbyne-ops) | `HdrHist`, OpenMetrics, GCRA/`TokenBucket`, jittered `Backoff`, and `CircuitBreaker`. |
| [carbyne-debug](https://docs.rs/carbyne-debug) | Hexdump, byte-diff, Myers/Patience diff, and zero-copy ELF64/DWARF viewer. |
| [carbyne-cli](https://docs.rs/carbyne-cli) | Arg parser, SemVer 2.0, ANSI/TrueColor styling, tables/bars/sparklines, and layered config. |
| [carbyne-io](https://docs.rs/carbyne-io) | OS-independent batch completion I/O, `Lease`-owned DMA buffers, and cancellation safety. |
| [carbyne-runtime](https://docs.rs/carbyne-runtime) | Thread-per-core executor, `io_uring` & `kqueue` reactors, sharded runtime, sync, threads, signals, processes, and tracing. |
| [carbyne-net](https://docs.rs/carbyne-net) | Zero-allocation IP/socket addresses, CIDR prefixes, and raw kernel `sockaddr` codecs. |
| [carbyne-crypto](https://docs.rs/carbyne-crypto) | Constant-time, hardware-accelerated classical and post-quantum crypto (`X25519MLKEM768`, `ML-KEM`, `ML-DSA`, `AES-256-GCM`, `BLAKE3`, …). |
| [carbyne-dns](https://docs.rs/carbyne-dns) | Async cached DNS stub resolver (UDP + TCP fallback), simulatable under `carbyne-sim`. |
| [carbyne-tls](https://docs.rs/carbyne-tls) | In-house, post-quantum-first TLS 1.3 (RFC 8446 / 10024 / 9881) and strict X.509 verifier. |
| [carbyne-http](https://docs.rs/carbyne-http) | Zero-heap, anti-smuggling HTTP/1.0, HTTP/1.1, and HTTP/2 server, client, and router. |
| [carbyne-storage](https://docs.rs/carbyne-storage) | Crash-safe, sector-aligned, CRC32C hash-chained `RecordLog`/WAL and atomic checkpoints. |
| [carbyne-sim](https://docs.rs/carbyne-sim) | Single-seed deterministic simulator (`SimEngine`), fault injection, Swarm runner, fault shrinker, and `carbyne_sim` CLI. |

## Platforms & development

Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and iOS (`aarch64` device & simulator, packaged as `Carbyne.xcframework`) are supported and tested on CI. Windows (`x86_64`) and `wasm32` cross-compile cleanly across all 25 crates, with native runtime backends on the roadmap.

All tools are pinned in [`flake.nix`](flake.nix) and run through [`justfile`](justfile):

```sh
nix develop
just check              # fmt, lint, feature matrix, build, tests, ELF/Mach-O audits
just fast carbyne-http  # quick inner loop for one crate
just miri               # strict-provenance Miri (Stacked & Tree Borrows)
just --list             # crypto audits, QEMU matrix, simulator CLI, and more
```

## Security

On Linux, binaries build as static-pie by default, so the kernel loads their code and static data at a random address on every run. `_start` applies the relocations itself, then makes the relocated pointer tables read-only. To build fixed-address binaries instead, pass `--config .cargo/no-pie.toml` to Cargo. For one debugging run, `setarch -R ./app` (or `gdb`) disables randomization without a rebuild.

[`carbyne-crypto`](https://docs.rs/carbyne-crypto) and [`carbyne-tls`](https://docs.rs/carbyne-tls) go through heavy in-house testing (Wycheproof, differential tests against OpenSSL/Go/Python, Valgrind `ctgrind`, Dudect, fuzzing, and live interop), but they haven't had an independent third-party audit yet. Use them at your own risk.

If you need audited or FIPS cryptography, disable the `native` / `crypto-native` feature and supply your own backend via `carbyne_crypto::CryptoProvider`. Ready-made adapters for `aws-lc-rs`, BoringSSL, OpenSSL, and RustCrypto live in [`providers/carbyne-crypto-providers`](providers/carbyne-crypto-providers).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
