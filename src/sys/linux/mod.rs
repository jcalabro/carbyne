#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
#[cfg(target_arch = "x86_64")]
use x86_64 as arch;

use super::{Errno, Fd};

fn decode(ret: isize) -> Result<usize, Errno> {
    // Linux encodes errno in `-4095..=-1`.
    if (-4095..0).contains(&ret) {
        let code = u16::try_from(ret.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }
    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, Errno> {
    let raw_fd = (fd.as_raw() as isize).cast_unsigned();
    // SAFETY: `buf` is valid for reads of `buf.len()` bytes for the duration of `write(2)`.
    let ret = unsafe { arch::syscall3(arch::SYS_WRITE, raw_fd, buf.as_ptr() as usize, buf.len()) };
    decode(ret)
}

#[allow(unsafe_code)]
pub fn exit_group(code: i32) -> ! {
    let raw_code = (code as isize).cast_unsigned();
    // SAFETY: `exit_group(2)` terminates all threads and never returns.
    unsafe { arch::syscall1_noreturn(arch::SYS_EXIT_GROUP, raw_code) }
}
