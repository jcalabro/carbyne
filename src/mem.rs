//! Freestanding C ABI memory routines and unwind stub required by LLVM and `libcore`
//! when linking `no_std` binaries without `libc`.
//!
//! Raw pointer implementations stay private; safe slice/`CStr` wrappers are exposed so
//! tests (including under Miri with strict provenance) can exercise every routine
//! without `unsafe` at call sites.

#![allow(unsafe_code)]

use core::ffi::CStr;

/// Copies `dst.len().min(src.len())` bytes from `src` to `dst` and returns the count copied.
pub fn copy_nonoverlapping(dst: &mut [u8], src: &[u8]) -> usize {
    let n = dst.len().min(src.len());

    // SAFETY: `dst` and `src` are valid non-overlapping slices of at least `n` bytes.
    let _ = unsafe { copy_nonoverlapping_bytes(dst.as_mut_ptr(), src.as_ptr(), n) };
    n
}

/// Copies `len` bytes within `buf` from `src_start..src_start + len` to
/// `dst_start..dst_start + len`, handling overlap. Returns `false` if either range is
/// out of bounds.
#[must_use]
pub fn copy_within(buf: &mut [u8], src_start: usize, dst_start: usize, len: usize) -> bool {
    let src_in_bounds = src_start
        .checked_add(len)
        .is_some_and(|end| end <= buf.len());
    let dst_in_bounds = dst_start
        .checked_add(len)
        .is_some_and(|end| end <= buf.len());

    if !src_in_bounds || !dst_in_bounds {
        return false;
    }

    let base = buf.as_mut_ptr();

    // SAFETY: `dst_start <= buf.len()` within `buf`.
    let dst = unsafe { base.add(dst_start) };
    // SAFETY: `src_start <= buf.len()` within `buf`; derived from `base` for shared provenance.
    let src = unsafe { base.add(src_start) }.cast_const();

    // SAFETY: Both `[src..src+len]` and `[dst..dst+len]` lie within `buf`.
    let _ = unsafe { copy_overlapping_bytes(dst, src, len) };
    true
}

/// Fills `dst` with the low 8 bits of `c` (`memset` semantics).
pub fn fill(dst: &mut [u8], c: i32) {
    // SAFETY: `dst` is valid for writes of `dst.len()` bytes.
    let _ = unsafe { fill_bytes(dst.as_mut_ptr(), c, dst.len()) };
}

/// Lexicographically compares the first `s1.len().min(s2.len())` unsigned bytes (`memcmp` semantics).
#[must_use]
pub fn compare(s1: &[u8], s2: &[u8]) -> i32 {
    let n = s1.len().min(s2.len());

    // SAFETY: Both `s1` and `s2` are valid for reads of at least `n` bytes.
    unsafe { compare_bytes(s1.as_ptr(), s2.as_ptr(), n) }
}

/// Computes the byte length of `s` excluding its NUL terminator (`strlen` semantics).
#[must_use]
pub fn c_str_len(s: &CStr) -> usize {
    // SAFETY: `CStr` guarantees a valid NUL-terminated sequence of initialized bytes.
    unsafe { c_string_len(s.as_ptr().cast::<u8>()) }
}

/// Forward byte-by-byte copy used when `rep movsb` is unavailable (non-x86_64 or Miri).
///
/// # Safety
///
/// If `n > 0`, `src` must be valid for reads of `n` bytes, `dst` must be valid for
/// writes of `n` bytes, and `dst` must not lie inside `(src..src + n)`.
#[cfg(not(all(target_arch = "x86_64", not(miri))))]
#[inline]
unsafe fn copy_forward_bytes(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0usize;

    while i < n {
        // SAFETY: `i < n` within `[src..src+n]`.
        let s_ptr = unsafe { src.add(i) };
        // SAFETY: `s_ptr` is readable and forward order preserves uncopied source bytes.
        let byte = unsafe { *s_ptr };

        // SAFETY: `i < n` within `[dst..dst+n]`.
        let d_ptr = unsafe { dst.add(i) };
        // SAFETY: `d_ptr` is writable.
        unsafe {
            *d_ptr = byte;
        }

        #[cfg(not(miri))]
        // SAFETY: Empty asm acts purely as a loop-idiom optimization barrier.
        unsafe {
            core::arch::asm!("", options(nomem, nostack, preserves_flags));
        }

        i += 1;
    }

    dst
}

/// Copies `n` non-overlapping bytes from `src` to `dst` and returns `dst`.
///
/// # Safety
///
/// If `n > 0`, `src` must be valid for reads of `n` bytes, `dst` must be valid for
/// writes of `n` bytes, and the two regions must not overlap.
#[inline(never)]
unsafe fn copy_nonoverlapping_bytes(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // Hardware fast-string copy (`rep movsb`, ERMSB / FSRM accelerated on modern
        // Intel and AMD CPUs, and valid on every x86_64 CPU back to 2003 Opteron).
        // System V AMD64 psABI guarantees `RFLAGS.DF == 0` on function entry.
        // Using `asm!` also prevents LLVM's LoopIdiomRecognize from lowering `memcpy`
        // into a recursive call to `memcpy` under LTO.
        // SAFETY: Caller guarantees non-overlapping valid `[src..src+n]` and `[dst..dst+n]`,
        // and SysV ABI guarantees `DF == 0`.
        unsafe {
            core::arch::asm!(
                "rep movsb",
                inout("rcx") n => _,   // rcx: byte count, decremented to 0
                inout("rdi") dst => _, // rdi: destination cursor
                inout("rsi") src => _, // rsi: source cursor
                options(nostack, preserves_flags),
            );
        }

        dst
    }

    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        // SAFETY: Caller guarantees non-overlapping valid `[src..src+n]` and `[dst..dst+n]`.
        unsafe { copy_forward_bytes(dst, src, n) }
    }
}

/// Copies `n` potentially overlapping bytes from `src` to `dst` and returns `dst`.
///
/// # Safety
///
/// If `n > 0`, `src` must be valid for reads of `n` bytes and `dst` must be valid
/// for writes of `n` bytes.
#[inline(never)]
unsafe fn copy_overlapping_bytes(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if n == 0 || core::ptr::eq(dst.cast_const(), src) {
        return dst;
    }

    // Compare addresses without losing provenance: if `dst` lies strictly inside
    // `(src .. src + n)`, copy backwards from the end; otherwise forward copy is safe.
    let dst_addr = dst.addr();
    let src_addr = src.addr();

    if dst_addr > src_addr && dst_addr - src_addr < n {
        // Copy backwards in Rust rather than setting `RFLAGS.DF = 1` (`std`), because
        // `DF = 1` violates the System V ABI if an asynchronous signal handler runs
        // before `cld`, and backward `rep movsb` is microcode-slow on modern CPUs.
        let mut i = n;

        while i > 0 {
            i -= 1;

            // SAFETY: `i < n` within `[src..src+n]`.
            let s_ptr = unsafe { src.add(i) };
            // SAFETY: Backward order preserves uncopied source bytes.
            let byte = unsafe { *s_ptr };

            // SAFETY: `i < n` within `[dst..dst+n]`.
            let d_ptr = unsafe { dst.add(i) };
            // SAFETY: `d_ptr` is writable.
            unsafe {
                *d_ptr = byte;
            }

            #[cfg(not(miri))]
            // SAFETY: Empty asm prevents LLVM from lowering this loop into `memmove`.
            unsafe {
                core::arch::asm!("", options(nomem, nostack, preserves_flags));
            }
        }

        dst
    } else {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            // SAFETY: Forward `rep movsb` is architecturally defined when `dst < src`.
            unsafe { copy_nonoverlapping_bytes(dst, src, n) }
        }

        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            // SAFETY: `dst` does not lie in `(src..src+n)`, so forward copy preserves source bytes.
            unsafe { copy_forward_bytes(dst, src, n) }
        }
    }
}

/// Fills `n` bytes at `dst` with the low 8 bits of `c` and returns `dst`.
///
/// # Safety
///
/// If `n > 0`, `dst` must be valid for writes of `n` bytes.
#[inline(never)]
unsafe fn fill_bytes(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    let byte = u8::try_from(c & 0xff).unwrap_or(0);

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // Hardware fast-string store (`rep stosb`, ERMSB / FSRS accelerated on modern
        // CPUs and valid across all x86_64 hardware).
        // SAFETY: Caller guarantees `[dst..dst+n]` is writable and SysV ABI guarantees `DF == 0`.
        unsafe {
            core::arch::asm!(
                "rep stosb",
                inout("rcx") n => _,   // rcx: byte count, decremented to 0
                inout("rdi") dst => _, // rdi: destination cursor
                in("al") byte,         // al:  fill byte value
                options(nostack, preserves_flags),
            );
        }

        dst
    }

    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        let mut i = 0usize;

        while i < n {
            // SAFETY: `i < n` within `[dst..dst+n]`.
            let d_ptr = unsafe { dst.add(i) };
            // SAFETY: `d_ptr` is writable.
            unsafe {
                *d_ptr = byte;
            }

            #[cfg(not(miri))]
            // SAFETY: Empty asm prevents LLVM from lowering this loop into `memset`.
            unsafe {
                core::arch::asm!("", options(nomem, nostack, preserves_flags));
            }

            i += 1;
        }

        dst
    }
}

/// Lexicographically compares `n` unsigned bytes at `s1` and `s2` (`memcmp` semantics).
///
/// # Safety
///
/// If `n > 0`, `s1` and `s2` must each be valid for reads of `n` bytes.
#[must_use]
#[inline(never)]
unsafe fn compare_bytes(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let mut i = 0usize;

    while i < n {
        // SAFETY: `i < n` within `[s1..s1+n]`.
        let p1 = unsafe { s1.add(i) };
        // SAFETY: `p1` is readable.
        let b1 = unsafe { *p1 };

        // SAFETY: `i < n` within `[s2..s2+n]`.
        let p2 = unsafe { s2.add(i) };
        // SAFETY: `p2` is readable.
        let b2 = unsafe { *p2 };

        if b1 != b2 {
            // C99 §7.24.4.1 requires unsigned byte comparison (`unsigned char`).
            return i32::from(b1) - i32::from(b2);
        }

        #[cfg(not(miri))]
        // SAFETY: Empty asm prevents LLVM from lowering this loop into `memcmp`/`bcmp`.
        unsafe {
            core::arch::asm!("", options(nomem, nostack, preserves_flags));
        }

        i += 1;
    }

    0
}

/// Computes the length of a NUL-terminated byte string (`strlen` semantics).
///
/// # Safety
///
/// `s` must point to a NUL-terminated sequence of initialized bytes.
#[must_use]
#[inline(never)]
unsafe fn c_string_len(s: *const u8) -> usize {
    let mut len = 0usize;

    loop {
        // SAFETY: Caller guarantees a NUL terminator exists within the allocation.
        let ptr = unsafe { s.add(len) };
        // SAFETY: `ptr` points to an initialized byte up to and including NUL.
        let b = unsafe { *ptr };

        if b == 0 {
            return len;
        }

        #[cfg(not(miri))]
        // SAFETY: Empty asm prevents LLVM from lowering this loop into `strlen`.
        unsafe {
            core::arch::asm!("", options(nomem, nostack, preserves_flags));
        }

        len += 1;
    }
}

#[cfg(all(not(test), not(miri)))]
mod symbols {
    use core::ffi::{c_char, c_int, c_void};

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        // SAFETY: C ABI `memcpy` caller upholds valid non-overlapping `dst`/`src` of length `n`.
        unsafe { super::copy_nonoverlapping_bytes(dst.cast::<u8>(), src.cast::<u8>(), n) }.cast()
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        // SAFETY: C ABI `memmove` caller upholds valid `dst`/`src` of length `n`.
        unsafe { super::copy_overlapping_bytes(dst.cast::<u8>(), src.cast::<u8>(), n) }.cast()
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memset(dst: *mut c_void, c: c_int, n: usize) -> *mut c_void {
        // SAFETY: C ABI `memset` caller upholds valid writable `dst` of length `n`.
        unsafe { super::fill_bytes(dst.cast::<u8>(), c, n) }.cast()
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
        // SAFETY: C ABI `memcmp` caller upholds valid readable `s1`/`s2` of length `n`.
        unsafe { super::compare_bytes(s1.cast::<u8>(), s2.cast::<u8>(), n) }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn bcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
        // SAFETY: `bcmp` has identical safety preconditions to `memcmp`.
        unsafe { super::compare_bytes(s1.cast::<u8>(), s2.cast::<u8>(), n) }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn strlen(s: *const c_char) -> usize {
        // SAFETY: C ABI `strlen` caller passes a valid NUL-terminated string pointer.
        unsafe { super::c_string_len(s.cast::<u8>()) }
    }

    /// Referenced by prebuilt `libcore.rlib` `.eh_frame` CIE descriptors; never called
    /// because all profiles compile with `panic = "abort"`.
    #[unsafe(no_mangle)]
    extern "C" fn rust_eh_personality() -> ! {
        crate::exit(101)
    }
}
