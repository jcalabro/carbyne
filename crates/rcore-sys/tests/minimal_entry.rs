#![no_std]
#![no_main]

// Verifies that a binary calling zero `rcore` functions inside `main` still pulls
// `_start` and `.note.ABI-tag` out of `librcore.rlib` and exits cleanly with 0.
rcore_sys::entry!(main);

const fn main(_args: rcore_sys::ProcessArgs) -> i32 {
    0
}
