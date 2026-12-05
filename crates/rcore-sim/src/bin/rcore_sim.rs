#![no_std]
#![no_main]

use rcore_sys::ProcessArgs;

fn main(args: ProcessArgs) -> i32 {
    rcore_sim::run_cli(args)
}

rcore_sys::entry!(main);
