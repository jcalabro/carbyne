# carbyne

[![CI](https://github.com/jcalabro/carbyne/actions/workflows/ci.yml/badge.svg)](https://github.com/jcalabro/carbyne/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/carbyne.svg)](https://crates.io/crates/carbyne)
[![docs.rs](https://img.shields.io/docsrs/carbyne)](https://docs.rs/carbyne)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![no_std](https://img.shields.io/badge/no__std-zero--dependency-brightgreen.svg)](#the-crate-ecosystem)

**A freestanding, zero-dependency, `#![no_std]` / `#![no_main]` Rust standard library and deterministic async runtime — built from raw kernel boundaries all the way up to HTTP/2, post-quantum TLS 1.3, crash-safe storage, and multi-node cluster simulation.**

> *Named after [carbyne](https://en.wikipedia.org/wiki/Linear_acetylenic_carbon), a linear chain of carbon atoms predicted to be one of the strongest, stiffest materials possible — maximum strength, zero wasted mass.*

---

## What is `carbyne`?

`carbyne` is a ground-up replacement for the Rust standard library and its surrounding systems ecosystem. Instead of pulling in `std`, `libc`, and a sprawling dependency graph, `carbyne` gives you a cohesive, modular toolkit of **25 zero-dependency crates** designed for software where predictability, performance, and correctness aren't optional.

Everything fits together cleanly — from startup entry points and SIMD memory primitives to fixed-capacity collections, structured codecs, compression, constant-time post-quantum cryptography, completion-based async I/O, networking, a crash-safe WAL, and a single-seed deterministic simulator.

---

## Why are we building this?

Most systems code accumulates invisible behavior over time: hidden heap allocations behind innocuous APIs, surprise page faults on hot paths, ambient clocks and randomness that make bugs impossible to reproduce, and hundreds of transitive crates whose assumptions subtly clash.

We're writing `carbyne` to push toward a different baseline:

- **Zero magic, zero surprises** — No `std`, no external runtime dependencies, and on Linux not even `libc`. Just direct syscalls, explicit budgets, and fully static binaries where the code says exactly what it does.
- **Explicit memory, by default** — Reserve and pre-fault your memory once up front, then carve arenas, scratch scopes, and reusable object pools out of it. No hidden `malloc`, no surprise OOMs mid-request, and no runtime page-fault jitter.
- **Test the impossible, deterministically** — Inspired by TigerBeetle and FoundationDB, every source of nondeterminism (network, disk, timers, clocks, PRNGs, inter-shard messaging) is an explicit capability. Swap the OS reactor for `carbyne-sim` and torture-test an entire multi-node cluster from a single `u64` seed.
- **Unapologetically strict** — Compiler and Clippy lints are cranked to the ceiling (`#![forbid(unsafe_code)]` across safe modules, no `unwrap`/`expect`/`panic`/indexing, overflow checks kept on even in `--release`), backed by Miri, QEMU, constant-time audits, and live protocol interop.

---

## How it works (the 60-second tour)

```text
  Your Application  (#![no_std], #![no_main]  —or—  hosted inside std / iOS)
  ──────────────────────────────────────────────────────────────────────────
  Protocols & Data    │ carbyne-http · carbyne-tls · carbyne-dns · carbyne-storage
  Utilities & Codecs  │ carbyne-encoding · carbyne-compress · carbyne-crypto · carbyne-cli · …
  Async & Simulation  │ carbyne-runtime (io_uring / kqueue) ◄──swappable──► carbyne-sim (DST)
  Core Foundations    │ carbyne-alloc (MemoryMap / Arena / Pool) · carbyne-collections · carbyne-bytes
  Kernel Boundary     │ carbyne-sys (direct syscalls on Linux · libSystem ABI on Apple · SIMD)
```

### 1. Up-front, zero-fault memory (`carbyne-alloc`)
At startup, your program requests a `MemoryMap` from the OS — flanked by `PROT_NONE` hardware guard pages, aligned for huge pages, and eagerly pre-faulted (`PopulateWrite`). From that single mapping you borrow an `Arena`, split static budgets across subsystems, open per-request `Scratch` scopes, or allocate fixed-slot `Pool`s with `Lease`-owned buffers. Once startup finishes, your hot path never calls the OS allocator or takes a page fault.

### 2. Batch completion I/O & swappable async (`carbyne-io` + `carbyne-runtime`)
`carbyne-runtime` runs a thread-per-core cooperative executor built around batch completion I/O — `io_uring` on Linux and `kqueue` on Apple platforms — with `Lease`-owned DMA buffers and cancellation-safe ("zombie") handling so in-flight kernel operations can never corrupt reclaimed memory.

### 3. Single-seed Deterministic Simulation Testing (`carbyne-sim`)
Because every I/O operation, clock read, and random draw flows through explicit traits, the exact same application code runs unmodified inside `SimEngine`: a multi-node × multi-shard simulator with hostile fault injection (network partitions, packet drops and reordering, crash/torn disk writes, clock skew), a Swarm campaign runner, a delta-debugging fault shrinker, and a DFS schedule explorer. Hit a 1-in-a-million bug? Replay it bit-for-bit from one seed.

### 4. Drop-in entry point — or hosted embedding
One macro (`carbyne::entry!(main);`) wires up freestanding `#![no_main]` process startup, argument/environment parsing, and clean exit. Want to use `carbyne` inside an existing `std` program or embed it in an iOS app? Enable the `hosted` Cargo feature (or package `Carbyne.xcframework`).

---

## A quick taste

Depend on the umbrella [`carbyne`](https://docs.rs/carbyne) crate with only the features you want (or depend on individual `carbyne-*` crates directly for the fastest compile times):

```toml
[dependencies]
carbyne = { version = "0.1", default-features = false, features = ["alloc", "bytes"] }
```

```rust
#![no_std]
#![no_main]

use carbyne::alloc::MemoryMap;
use carbyne::prelude::*;
use carbyne::{ProcessArgs, write_stdout_all};

carbyne::entry!(main);

fn main(args: ProcessArgs) -> i32 {
    // Reserve & pre-fault 1 MiB once up front (with hardware guard pages).
    let Ok(mut map) = MemoryMap::new(1024 * 1024, &args) else {
        return 1;
    };
    let mut arena = map.arena();

    // Carve a bounded UTF-8 string directly from the arena — no hidden heap.
    let Ok(mut msg) = arena.carve_str(128) else {
        return 1;
    };
    let _ = msg.try_push_str("hello from carbyne — zero std, zero libc, zero hidden heap!\n");
    let _ = write_stdout_all(msg.as_bytes());
    0
}
```

---

## The crate ecosystem

Every crate in the workspace is documented on **docs.rs** and can be used standalone or through the [`carbyne`](https://docs.rs/carbyne) umbrella facade:

### Umbrella
| Crate | Docs | What it does |
| :--- | :--- | :--- |
| **`carbyne`** | [![docs.rs](https://img.shields.io/docsrs/carbyne)](https://docs.rs/carbyne) | Feature-gated umbrella facade and `prelude` re-exporting the entire workspace. |

### Kernel, Memory & Core Data Structures
| Crate | Docs | What it does |
| :--- | :--- | :--- |
| **`carbyne-sys`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-sys)](https://docs.rs/carbyne-sys) | Freestanding `#![no_std]`/`#![no_main]` entry, direct syscalls, SIMD memory primitives, runtime `CpuFeatures`, and always-on invariants. |
| **`carbyne-alloc`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-alloc)](https://docs.rs/carbyne-alloc) | Pre-faulted `MemoryMap` reservations, `Arena`, `Scratch`, `Pool`, `Lease`, `Align`, and `Zeroable`. |
| **`carbyne-collections`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-collections)](https://docs.rs/carbyne-collections) | Fixed-capacity collections (`FixedVec`, `FixedTable`, `BTreeMap`, `RingBuf`, `SlotMap`, `LruCache`, `S3FifoCache`, `RadixTree`, `CsrGraph`, …) carved from arenas or stack slices. |
| **`carbyne-bytes`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-bytes)](https://docs.rs/carbyne-bytes) | Bounds-checked `ByteBuf`, zero-copy `ByteReader`, bit I/O, columnar buffers, and bounded UTF-8 strings (`FixedStr`, `InlineStr`). |
| **`carbyne-math`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-math)](https://docs.rs/carbyne-math) | Bit-reproducible `no_std` `libm`, fixed-width `U256`/`U512`, exact `Decimal`, geometry/color math, and zero-heap sorting/graph algorithms. |
| **`carbyne-time`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-time)](https://docs.rs/carbyne-time) | Strongly typed `Instant`/`Duration`, explicit `Clock` capability, and arena-backed `TimerWheel`. |
| **`carbyne-rand`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-rand)](https://docs.rs/carbyne-rand) | Explicit seeded deterministic PRNGs and swarm testing distributions. |
| **`carbyne-path`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-path)](https://docs.rs/carbyne-path) | Zero-allocation NUL-free paths, inline NUL-terminated `PathBuf`, and capability-oriented filesystem flags. |

### Text, Codecs, Hashing, Compression & Diagnostics
| Crate | Docs | What it does |
| :--- | :--- | :--- |
| **`carbyne-hash`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-hash)](https://docs.rs/carbyne-hash) | Hardware-dispatched non-cryptographic checksums (CRC32C, …), fast hashes, and consistent hashing. |
| **`carbyne-text`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-text)](https://docs.rs/carbyne-text) | Zero-allocation string utilities, SIMD search, UTF-8 validation, exact float codecs, and `SourceSpan` diagnostics. |
| **`carbyne-encoding`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-encoding)](https://docs.rs/carbyne-encoding) | Zero-allocation binary-to-text, varints, and structured data codecs (JSON, TOML, YAML 1.2, CBOR, CSV). |
| **`carbyne-compress`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-compress)](https://docs.rs/carbyne-compress) | Caller-workspace zero-allocation compression (LZ4, Deflate/Zlib/Gzip, Zstd) and path-safe USTAR/PAX tar archives. |
| **`carbyne-ops`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-ops)](https://docs.rs/carbyne-ops) | Deterministic observability and resilience: `HdrHist`, OpenMetrics, GCRA/`TokenBucket`, jittered `Backoff`, and `CircuitBreaker`. |
| **`carbyne-debug`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-debug)](https://docs.rs/carbyne-debug) | Zero-allocation diagnostics: canonical hexdump, byte-diff, linear-space Myers/Patience diff, and zero-copy ELF64/DWARF viewer. |
| **`carbyne-cli`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-cli)](https://docs.rs/carbyne-cli) | Zero-allocation CLI toolkit: table-driven arg parser, SemVer 2.0, ANSI/TrueColor styling, Unicode-width tables/bars/sparklines, and layered TOML/YAML/Env/CLI config. |

### Async Runtime, Networking, Cryptography & Storage
| Crate | Docs | What it does |
| :--- | :--- | :--- |
| **`carbyne-io`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-io)](https://docs.rs/carbyne-io) | OS-independent batch completion I/O primitives, `Lease`-owned DMA buffers, and zombie cancellation safety. |
| **`carbyne-runtime`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-runtime)](https://docs.rs/carbyne-runtime) | Thread-per-core cooperative executor, `io_uring` & `kqueue` reactors, sharded runtime, sync primitives, threads, signals, processes, and tracing. |
| **`carbyne-net`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-net)](https://docs.rs/carbyne-net) | Zero-allocation IP/socket address types, CIDR prefixes, and raw kernel `sockaddr` codecs. |
| **`carbyne-crypto`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-crypto)](https://docs.rs/carbyne-crypto) | Zero-dependency, hardware-accelerated, constant-time classical & post-quantum cryptography (`X25519MLKEM768`, `ML-KEM`, `ML-DSA`, `Ed25519`, `AES-256-GCM`, `XChaCha20-Poly1305`, `BLAKE3`, `Argon2`, …). |
| **`carbyne-dns`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-dns)](https://docs.rs/carbyne-dns) | Zero-allocation async cached DNS stub resolver (UDP + TCP fallback), 100% simulatable under `carbyne-sim`. |
| **`carbyne-tls`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-tls)](https://docs.rs/carbyne-tls) | In-house, zero-dependency, post-quantum-first TLS 1.3 (RFC 8446 / 10024 / 9881) and strict X.509 chain verifier. |
| **`carbyne-http`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-http)](https://docs.rs/carbyne-http) | Zero-heap, anti-smuggling HTTP/1.0, HTTP/1.1, and HTTP/2 (RFC 9110/9112/9113/7541) server, client, router, and semantics. |
| **`carbyne-storage`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-storage)](https://docs.rs/carbyne-storage) | Crash-safe, sector-aligned, CRC32C hash-chained `RecordLog`/WAL and atomic checkpointing engine. |

### Deterministic Simulation & Testing
| Crate | Docs | What it does |
| :--- | :--- | :--- |
| **`carbyne-sim`** | [![docs.rs](https://img.shields.io/docsrs/carbyne-sim)](https://docs.rs/carbyne-sim) | Single-seeded multi-node × multi-shard simulation engine (`SimEngine`), fault injection, Swarm DST runner, fault shrinker, DFS schedule explorer, and `carbyne_sim` CLI. |

---

## Platform support

| Target | Status | Details |
| :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | **First-class** | Direct syscalls, zero `libc`, static ELF binaries, `io_uring` reactor, verified across a QEMU kernel & CPU matrix. |
| **macOS** (`aarch64`) | **First-class** | Public `libSystem` ABI (verified zero steady-state `malloc` via `malloc_logger`), `kqueue` reactor, Mach-O & ABI audits. |
| **iOS** (`aarch64` device & simulator) | **First-class** | `kqueue` reactor, `Carbyne.xcframework` packaging, audited and tested via `simctl`. |
| **Windows** (`x86_64`) & **WebAssembly** (`wasm32`) | **Cross-checked** | All 25 workspace crates compile cleanly on CI (7 target triples verified on every push); native OS backends are on the roadmap. |

---

## Hacking on `carbyne`

All compilers, linkers, QEMU images, Valgrind, and interop tools are pinned in [`flake.nix`](flake.nix) for bit-reproducible local development, with [`justfile`](justfile) driving every workflow:

```bash
# Enter the pinned Nix dev shell
nix develop

# Run all fast checks (format, lint, feature matrix, build, tests, ELF/Mach-O gates)
just check

# Fast inner loop for a single crate (~1–2s)
just fast carbyne-http

# Run strict-provenance Miri (Stacked & Tree Borrows)
just miri

# Drive the deterministic multi-node simulator from a single seed
just sim --help

# Run the constant-time cryptography audit or QEMU kernel/CPU verification matrix
just verify-crypto
just test-qemu

# See every available recipe
just --list
```

---

## Security notice

We take cryptography and protocol security seriously: [`carbyne-crypto`](https://docs.rs/carbyne-crypto) and [`carbyne-tls`](https://docs.rs/carbyne-tls) are tested against Wycheproof vectors, differential oracles (OpenSSL, Go, Python), Valgrind `ctgrind`, Dudect statistical timing checks, disassembly audits, Arm64 `FEAT_DIT`, zeroization checks, live multi-tool interop, and structure-aware fuzzing.

**That said, our in-house cryptography and TLS implementations have not yet received an independent third-party security audit.** Please treat them accordingly and use them at your own risk!

If you're shipping a workload that requires third-party audited or FIPS-validated cryptography, you don't have to give up `carbyne`: disable the `native` / `crypto-native` feature and plug in your own backend via [`carbyne_crypto::CryptoProvider`](https://docs.rs/carbyne-crypto). We also maintain ready-to-use external provider adapters in [`providers/carbyne-crypto-providers`](providers/carbyne-crypto-providers) for **AWS-LC (`aws-lc-rs`)**, **BoringSSL (`boring`)**, **OpenSSL 3.5+**, and **RustCrypto**.

---

## License

`carbyne` is dual-licensed under your choice of:

- **[MIT License](LICENSE-MIT)**
- **[Apache License, Version 2.0](LICENSE-APACHE)**

Pick whichever works best for your project.
