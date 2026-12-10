/// Writes `<suite> fail code=<code>` to stderr and returns the exit status for a failed suite.
///
/// A suite must not return its failure code as its status: the OS keeps only the low 8 bits, so
/// a code of 256 would read as success.
#[must_use]
pub fn fail_status(suite: &str, code: i32) -> i32 {
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    let mut rest = code.unsigned_abs();
    loop {
        at -= 1;
        // `rest % 10` is below 10.
        #[allow(clippy::cast_possible_truncation)]
        {
            digits[at] = b'0' + (rest % 10) as u8;
        }
        rest /= 10;
        if rest == 0 {
            break;
        }
    }

    let sign: &[u8] = if code < 0 { b"-" } else { b"" };
    for part in [suite.as_bytes(), b" fail code=", sign, &digits[at..], b"\n"] {
        let _ = carbyne_sys::write_stderr_all(part);
    }
    1
}

/// Reports a failed suite as [`fail_status`] does, then exits.
pub fn fail_exit(suite: &str, code: i32) -> ! {
    carbyne_sys::exit(fail_status(suite, code))
}
