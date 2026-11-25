#![no_std]
#![no_main]

rcore::entry!(main);

fn main(args: rcore::ProcessArgs) -> i32 {
    if args.argc() == 0 || args.page_size() < 4096 {
        return 1;
    }

    let msg = b"smoke ok\n";

    match rcore::write_stdout(msg) {
        Ok(n) if n == msg.len() => 0,
        _ => 1,
    }
}
