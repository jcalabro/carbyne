#![no_std]
#![no_main]

use rcore::ProcessArgs;

fn main(args: ProcessArgs) -> i32 {
    rcore::sim::run_cli(args)
}

rcore::entry!(main);
