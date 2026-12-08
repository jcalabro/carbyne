#![no_std]
#![no_main]

use carbyne_sys::ProcessArgs;

fn main(args: ProcessArgs) -> i32 {
    carbyne_sim::run_cli(args)
}

carbyne_sys::entry!(main);
