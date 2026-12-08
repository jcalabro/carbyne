#![no_std]
#![no_main]

// Verifies that a binary calling zero `carbyne` functions inside `main` still pulls
// `_start` and `.note.ABI-tag` out of `libcarbyne.rlib` and exits cleanly with 0.
carbyne_sys::entry!(main);

const fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    0
}
