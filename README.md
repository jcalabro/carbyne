# carbyne

A freestanding, zero-dependency, `no_std` / `no_main` Rust core library and deterministic async runtime.

## Design principles

- **No `std`, no `libc`, no external dependencies** — fully static binaries backed by direct syscalls.
- **Explicit memory** — reserve and pre-fault memory up front into arenas and pools; no hidden heap allocations.
- **`io_uring`-first async runtime** — thread-per-core cooperative executor swappable with a single-seed deterministic simulation engine (`carbyne-sim`).
- **Rigorously verified** — dual-arch Linux (`x86_64` / `aarch64`), Miri strict provenance, ELF invariants, QEMU kernel/CPU matrix, and constant-time crypto audits.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
