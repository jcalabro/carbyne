#![no_std]
#![no_main]

rcore::entry!(main);

fn main() -> i32 {
    let msg = b"smoke ok\n";
    match rcore::write_stdout(msg) {
        Ok(n) if n == msg.len() => 0,
        _ => 1,
    }
}
