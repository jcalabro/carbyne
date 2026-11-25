#![no_std]
#![no_main]

// Verifies that a binary calling zero `rcore` functions inside `main` still pulls
// `_start` and `.note.ABI-tag` out of `librcore.rlib` and exits cleanly with 0.
rcore::entry!(main);

fn main(_args: rcore::ProcessArgs) -> i32 {
    0
}
