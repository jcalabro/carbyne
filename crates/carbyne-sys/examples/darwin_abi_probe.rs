#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Emits every Darwin FFI constant and struct layout value from `carbyne-sys` and verifies live
//! XNU `O_RESOLVE_BENEATH` -> `ENOTCAPABLE` (`ErrorKind::NotCapable`) confinement behavior.

use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

#[cfg(target_vendor = "apple")]
fn main(_args: ProcessArgs) -> i32 {
    use core::fmt::Write as _;

    struct Stdout;
    impl core::fmt::Write for Stdout {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let _ = carbyne_sys::write_stdout_all(s.as_bytes());
            Ok(())
        }
    }

    if carbyne_sys::os::darwin::verify_beneath_confinement().is_err() {
        let _ = carbyne_sys::write_stderr_all(b"verify_beneath_confinement failed\n");
        return 2;
    }

    let mut out = Stdout;
    for &(name, value) in carbyne_sys::os::darwin::__abi_probe_entries() {
        let _ = writeln!(out, "{name}={value}");
    }
    let _ = writeln!(out, "live:verify_beneath_confinement=ok");
    0
}

#[cfg(not(target_vendor = "apple"))]
fn main(_args: ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"darwin_abi_probe requires Apple Darwin\n");
    1
}
