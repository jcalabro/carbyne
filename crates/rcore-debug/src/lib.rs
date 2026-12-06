#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Zero-allocation debugger & diagnostic toolkit (`#![forbid(unsafe_code)]`).
//!
//! - [`hexdump`]: Canonical `hexdump -C` / `xxd` formatter and annotated byte-diff.
//! - [`diff`]: Linear-space Myers $O(ND)$ diff, Patience diff, and unified diff formatter.
//! - [`elf`]: Zero-copy `Elf64View` (program/section headers, symbols, notes, DWARF `.debug_line`).

pub mod diff;
pub mod elf;
pub mod hexdump;

pub use diff::{DiffError, DiffOp, format_unified_diff, myers_diff_in, patience_diff_in};
pub use elf::{
    DwarfLineRow, Elf64View, ElfEndian, ElfError, ElfNote, Phdr64, Shdr64, Sym64,
    find_line_for_addr,
};
pub use hexdump::{HexdumpOptions, format_byte_diff, format_hexdump};
