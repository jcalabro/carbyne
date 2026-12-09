//! Freestanding C ABI memory routines and unwind stub required by LLVM and `libcore`
//! when linking `no_std` binaries without `libc`.
//!
//! Raw pointer implementations stay private; safe slice/`CStr` wrappers are exposed so
//! tests (including under Miri with strict provenance) can exercise every routine
//! without `unsafe` at call sites.

use core::cmp::Ordering;
use core::ffi::CStr;
use core::mem::MaybeUninit;
use core::ptr;
use core::slice;

/// Copies `dst.len().min(src.len())` bytes from `src` to `dst` and returns the count copied.
#[must_use]
#[inline]
#[allow(unsafe_code)]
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
#[allow(unsafe_code)]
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

/// Copies `count` potentially overlapping elements within `buf` from `src_start..src_start + count`
/// to `dst_start..dst_start + count` via `carbyne`'s raw byte `memmove` implementation, preserving
/// both uninitialized padding bytes and pointer provenance.
#[doc(hidden)]
#[must_use]
#[allow(unsafe_code)]
pub fn copy_elements_within<T: Copy>(
    buf: &mut [T],
    src_start: usize,
    dst_start: usize,
    count: usize,
) -> bool {
    let src_ok = src_start
        .checked_add(count)
        .is_some_and(|end| end <= buf.len());
    let dst_ok = dst_start
        .checked_add(count)
        .is_some_and(|end| end <= buf.len());
    if !src_ok || !dst_ok {
        return false;
    }

    let elem_size = size_of::<T>();
    if elem_size == 0 || count == 0 {
        return true;
    }

    let byte_len = count * elem_size;
    let base = buf.as_mut_ptr().cast::<u8>();

    // SAFETY: `dst_start * elem_size` is in bounds of `buf`.
    let dst = unsafe { base.add(dst_start * elem_size) };
    // SAFETY: `src_start * elem_size` is in bounds of `buf` and shares `base` provenance.
    let src = unsafe { base.add(src_start * elem_size) }.cast_const();

    // SAFETY: Valid in-bounds byte ranges of `T: Copy` elements within `buf`.
    let _ = unsafe { copy_overlapping_bytes(dst, src, byte_len) };
    true
}

/// Fills `dst` with the low 8 bits of `c` (`memset` semantics).
#[allow(unsafe_code)]
pub fn fill(dst: &mut [u8], c: i32) {
    // SAFETY: `dst` is valid for writes of `dst.len()` bytes.
    let _ = unsafe { fill_bytes(dst.as_mut_ptr(), c, dst.len()) };
}

/// Initializes every byte of `dst` with the low 8 bits of `c` (`memset` semantics) and returns the
/// initialized `&mut [u8]` slice.
#[inline]
#[allow(unsafe_code)]
pub fn fill_uninit(dst: &mut [MaybeUninit<u8>], c: i32) -> &mut [u8] {
    // SAFETY: `dst` is valid for writes of `dst.len()` bytes.
    let _ = unsafe { fill_bytes(dst.as_mut_ptr().cast::<u8>(), c, dst.len()) };
    // SAFETY: `fill_bytes` initialized all `dst.len()` bytes above.
    unsafe { dst.assume_init_mut() }
}

/// Register-level optimization barrier preventing LLVM from reasoning about `v` across
/// constant-time mask derivations without spilling `v` to stack memory.
#[must_use]
#[inline]
#[allow(unsafe_code, clippy::missing_const_for_fn)]
pub fn value_barrier_u64(mut v: u64) -> u64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri)))]
    // SAFETY: Empty inline assembly touches only the register holding `v`.
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            inout(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }

    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri))))]
    {
        v = core::hint::black_box(v);
    }

    v
}

#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub fn value_barrier_u8(v: u8) -> u8 {
    value_barrier_u64(u64::from(v)) as u8
}

#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub fn value_barrier_u16(v: u16) -> u16 {
    value_barrier_u64(u64::from(v)) as u16
}

#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub fn value_barrier_u32(v: u32) -> u32 {
    value_barrier_u64(u64::from(v)) as u32
}

#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub fn value_barrier_usize(v: usize) -> usize {
    value_barrier_u64(v as u64) as usize
}

mod zero_sealed {
    pub trait Sealed {}
}

/// Marker trait for primitive scalar types with no padding bytes whose all-zero bit representation
/// is valid and equal to zero (`false` for `bool`).
pub trait ZeroPrimitive: Copy + zero_sealed::Sealed {}

macro_rules! impl_zero_primitive {
    ($($ty:ty),* $(,)?) => {
        $(
            impl zero_sealed::Sealed for $ty {}
            impl ZeroPrimitive for $ty {}
        )*
    };
}

impl_zero_primitive!(
    bool, u8, i8, u16, i16, u32, i32, u64, i64, u128, i128, usize, isize
);

#[inline]
#[allow(unsafe_code)]
unsafe fn zeroize_raw(dst: *mut u8, len: usize) {
    if len == 0 {
        return;
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    // SAFETY: `dst` is valid for writes of `len > 0` bytes; inline `asm!` stores cannot be elided by DSE.
    unsafe {
        fill_bytes_x86(dst, 0, len);
    }

    #[cfg(all(target_arch = "aarch64", not(miri)))]
    // SAFETY: `dst` is valid for writes of `len > 0` bytes; inline `asm!` stores cannot be elided by DSE.
    unsafe {
        fill_bytes_aarch64(dst, 0, len);
    }

    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri))))]
    {
        let head = dst.align_offset(align_of::<u64>()).min(len);
        let mut i = 0usize;
        while i < head {
            // SAFETY: `i < head <= len`, so `dst.add(i)` is a valid writable byte.
            let slot = unsafe { dst.add(i) };
            // SAFETY: `slot` is valid for a 1-byte volatile write.
            unsafe { ptr::write_volatile(slot, 0u8) };
            i += 1;
        }

        while i + 8 <= len {
            #[allow(clippy::cast_ptr_alignment)]
            // SAFETY: `i + 8 <= len` and `dst.add(i)` is 8-byte aligned.
            let slot = unsafe { dst.add(i) }.cast::<u64>();
            // SAFETY: `slot` is valid and aligned for an 8-byte volatile write (never reads uninit bytes).
            unsafe { ptr::write_volatile(slot, 0u64) };
            i += 8;
        }

        while i < len {
            // SAFETY: `i < len`, so `dst.add(i)` is a valid writable byte.
            let slot = unsafe { dst.add(i) };
            // SAFETY: `slot` is valid for a 1-byte volatile write.
            unsafe { ptr::write_volatile(slot, 0u8) };
            i += 1;
        }
    }

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrites every byte of `dst` with `0` using non-elidable stores followed by a `SeqCst`
/// compiler fence so dead-store elimination cannot remove the wipe.
#[inline]
#[allow(unsafe_code)]
pub fn zeroize_bytes(dst: &mut [u8]) {
    // SAFETY: `dst` is valid for writes of `dst.len()` bytes.
    unsafe { zeroize_raw(dst.as_mut_ptr(), dst.len()) };
}

/// Overwrites every byte of `dst` (initialized or uninitialized) with `0` using non-elidable
/// stores followed by a `SeqCst` compiler fence, returning the initialized byte slice.
#[inline]
#[allow(unsafe_code)]
pub fn zeroize_uninit(dst: &mut [MaybeUninit<u8>]) -> &mut [u8] {
    let base = dst.as_mut_ptr().cast::<u8>();
    let len = dst.len();
    // SAFETY: `dst` is valid for writes of `len` bytes.
    unsafe { zeroize_raw(base, len) };
    // SAFETY: Every byte in `0..len` was initialized to `0` above and `base` derives from `dst`.
    unsafe { slice::from_raw_parts_mut(base, len) }
}

/// Overwrites every element of a padding-free primitive slice `dst` with `0` using non-elidable
/// stores followed by a `SeqCst` compiler fence.
#[inline]
#[allow(unsafe_code)]
pub fn zeroize_primitives<T: ZeroPrimitive>(dst: &mut [T]) {
    let byte_len = size_of_val(dst);
    // SAFETY: `T: ZeroPrimitive` has no padding and valid all-zero bits; `dst` is writable for `byte_len`.
    unsafe { zeroize_raw(dst.as_mut_ptr().cast::<u8>(), byte_len) };
}

/// Overwrites every element of `dst` with `zero` using volatile stores followed by a `SeqCst`
/// compiler fence.
#[inline]
#[allow(unsafe_code)]
pub fn zeroize_slice<T: Copy>(dst: &mut [T], zero: T) {
    for slot in dst {
        // SAFETY: `slot` is a valid, aligned, exclusively borrowed `T`.
        unsafe { ptr::write_volatile(slot, zero) };
    }

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrites `dst` with `zero` using a volatile store followed by a `SeqCst` compiler fence.
#[inline]
#[allow(unsafe_code)]
pub fn zeroize_val<T: Copy>(dst: &mut T, zero: T) {
    // SAFETY: `dst` is a valid, aligned, exclusively borrowed `T`.
    unsafe { ptr::write_volatile(dst, zero) };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Copies `min(dst.len(), src.len())` bytes from `src` into `dst` using the inlined `carbyne-sys`
/// byte copy kernel (avoiding an opaque `extern "C" memcpy` call) and returns the initialized prefix.
#[inline]
#[allow(unsafe_code)]
pub fn copy_bytes_to_uninit<'a>(dst: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a mut [u8] {
    let n = dst.len().min(src.len());
    if n > 0 {
        // SAFETY: `dst` and `src` are disjoint valid slices of at least `n` bytes.
        let _ =
            unsafe { copy_nonoverlapping_bytes(dst.as_mut_ptr().cast::<u8>(), src.as_ptr(), n) };
    }

    // SAFETY: `dst[..n]` was just initialized from `src[..n]`.
    unsafe { dst.split_at_mut(n).0.assume_init_mut() }
}

/// Lexicographically compares unsigned byte slices `s1` and `s2`, returning `< 0`, `0`, or `> 0`.
///
/// When the first mismatch occurs within `s1.len().min(s2.len())`, returns the unsigned byte
/// difference `i32::from(b1) - i32::from(b2)`; if one slice is a prefix of the other, breaks
/// ties by length.
#[must_use]
#[allow(unsafe_code)]
pub fn compare(s1: &[u8], s2: &[u8]) -> i32 {
    let n = s1.len().min(s2.len());

    // SAFETY: Both `s1` and `s2` are valid for reads of at least `n` initialized bytes.
    let prefix_cmp = unsafe { compare_bytes(s1.as_ptr(), s2.as_ptr(), n) };
    if prefix_cmp != 0 {
        return prefix_cmp;
    }

    match s1.len().cmp(&s2.len()) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// Finds the first NUL terminator in `bytes` via SIMD [`find_byte`] and returns the
/// NUL-terminated [`CStr`] prefix together with the remaining suffix past the NUL byte.
#[must_use]
#[inline]
#[allow(unsafe_code)]
pub fn split_cstr_prefix(bytes: &[u8]) -> Option<(&CStr, &[u8])> {
    let nul_idx = find_byte(bytes, 0)?;
    let (cstr_bytes, rest) = bytes.split_at_checked(nul_idx.wrapping_add(1))?;
    // SAFETY: `find_byte(bytes, 0)` locates the first `0x00` byte, so `cstr_bytes`
    // ends with `0x00` and contains no interior NUL bytes.
    let s = unsafe { CStr::from_bytes_with_nul_unchecked(cstr_bytes) };
    Some((s, rest))
}

/// Computes the byte length of `s` excluding its NUL terminator (`strlen` semantics).
#[must_use]
#[allow(unsafe_code)]
pub fn c_str_len(s: &CStr) -> usize {
    // SAFETY: `CStr` guarantees a valid NUL-terminated sequence of initialized bytes.
    unsafe { c_string_len(s.as_ptr().cast::<u8>()) }
}

/// Returns the first index of `needle` in `haystack`, or `None` if absent.
///
/// Never reads outside `haystack`, making it safe adjacent to `PROT_NONE` guard pages.
#[must_use]
#[inline]
pub fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    let len = haystack.len();
    if len == 0 {
        return None;
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if len >= 16 {
        // SAFETY: `haystack` is valid for reads of `len >= 16` initialized bytes.
        #[allow(unsafe_code)]
        return unsafe { find_byte_x86(haystack.as_ptr(), len, needle) };
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
    if len >= 16 {
        // SAFETY: `haystack` is valid for reads of `len >= 16` initialized bytes.
        #[allow(unsafe_code)]
        return unsafe { find_byte_aarch64(haystack.as_ptr(), len, needle) };
    }

    for (i, &b) in haystack.iter().enumerate() {
        if b == needle {
            return Some(i);
        }
    }

    None
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn find_byte_x86(ptr: *const u8, len: usize, needle: u8) -> Option<usize> {
    let splat = u128::from_ne_bytes([needle; 16]);
    let idx: usize;

    // 64-byte unrolled SSE2 integer-domain scan (`x86-64-v1` baseline) with invariant `splat`
    // register; jumps to the 16-byte step loop on hit and never reads outside `[ptr..ptr+len]`.
    // SAFETY: `len >= 16` initialized bytes at `ptr`.
    unsafe {
        core::arch::asm!(
            "cmp {rem}, 64",
            "jb 3f",
            "2:",
            "movdqu {v0}, xmmword ptr [{p}]",
            "movdqu {v1}, xmmword ptr [{p} + 16]",
            "movdqu {v2}, xmmword ptr [{p} + 32]",
            "movdqu {v3}, xmmword ptr [{p} + 48]",
            "pcmpeqb {v0}, {splat}",
            "pcmpeqb {v1}, {splat}",
            "pcmpeqb {v2}, {splat}",
            "pcmpeqb {v3}, {splat}",
            "por {v0}, {v1}",
            "por {v2}, {v3}",
            "por {v0}, {v2}",
            "pmovmskb {m0:e}, {v0}",
            "test {m0:e}, {m0:e}",
            "jnz 3f",
            "add {p}, 64",
            "sub {rem}, 64",
            "cmp {rem}, 64",
            "jae 2b",
            "3:",
            "cmp {rem}, 16",
            "jb 4f",
            "movdqu {v0}, xmmword ptr [{p}]",
            "pcmpeqb {v0}, {splat}",
            "pmovmskb {m0:e}, {v0}",
            "test {m0:e}, {m0:e}",
            "jnz 6f",
            "add {p}, 16",
            "sub {rem}, 16",
            "jmp 3b",
            "4:",
            "test {rem}, {rem}",
            "jz 5f",
            "lea {p}, [{p} + {rem} - 16]",
            "movdqu {v0}, xmmword ptr [{p}]",
            "pcmpeqb {v0}, {splat}",
            "pmovmskb {m0:e}, {v0}",
            "test {m0:e}, {m0:e}",
            "jnz 6f",
            "5:",
            "mov {idx}, -1",
            "jmp 7f",
            "6:",
            "bsf {m0:e}, {m0:e}",
            "sub {p}, {base}",
            "lea {idx}, [{p} + {m0}]",
            "7:",
            base = in(reg) ptr,
            p = inout(reg) ptr => _,
            rem = inout(reg) len => _,
            splat = in(xmm_reg) splat,
            m0 = out(reg) _,
            idx = out(reg) idx,
            v0 = out(xmm_reg) _,
            v1 = out(xmm_reg) _,
            v2 = out(xmm_reg) _,
            v3 = out(xmm_reg) _,
            options(nostack, readonly),
        );
    }

    if idx == usize::MAX { None } else { Some(idx) }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn find_byte_aarch64(ptr: *const u8, len: usize, needle: u8) -> Option<usize> {
    let idx: usize;

    // 64-byte unrolled AdvSIMD `cmeq` + `orr` + `umaxp` loop, stepping 16 bytes with `shrn`
    // nibble extraction to locate the first match; never reads outside `[ptr..ptr+len]`.
    // SAFETY: `len >= 16` initialized bytes at `ptr`, and `neon` is enabled.
    unsafe {
        core::arch::asm!(
            "dup {splat:v}.16b, {needle:w}",
            "cmp {rem}, #64",
            "b.lo 3f",
            "2:",
            "ldp {v0:q}, {v1:q}, [{p}]",
            "ldp {v2:q}, {v3:q}, [{p}, #32]",
            "cmeq {v0:v}.16b, {v0:v}.16b, {splat:v}.16b",
            "cmeq {v1:v}.16b, {v1:v}.16b, {splat:v}.16b",
            "cmeq {v2:v}.16b, {v2:v}.16b, {splat:v}.16b",
            "cmeq {v3:v}.16b, {v3:v}.16b, {splat:v}.16b",
            "orr {v0:v}.16b, {v0:v}.16b, {v1:v}.16b",
            "orr {v2:v}.16b, {v2:v}.16b, {v3:v}.16b",
            "orr {t0:v}.16b, {v0:v}.16b, {v2:v}.16b",
            "umaxp {t0:v}.16b, {t0:v}.16b, {t0:v}.16b",
            "fmov {m}, {t0:d}",
            "cbnz {m}, 3f",
            "add {p}, {p}, #64",
            "sub {rem}, {rem}, #64",
            "cmp {rem}, #64",
            "b.hs 2b",
            "3:",
            "cmp {rem}, #16",
            "b.lo 4f",
            "ldr {v0:q}, [{p}]",
            "cmeq {v0:v}.16b, {v0:v}.16b, {splat:v}.16b",
            "shrn {v0:v}.8b, {v0:v}.8h, #4",
            "fmov {m}, {v0:d}",
            "cbnz {m}, 6f",
            "add {p}, {p}, #16",
            "sub {rem}, {rem}, #16",
            "b 3b",
            "4:",
            "cbz {rem}, 5f",
            "add {p}, {p}, {rem}",
            "sub {p}, {p}, #16",
            "ldr {v0:q}, [{p}]",
            "cmeq {v0:v}.16b, {v0:v}.16b, {splat:v}.16b",
            "shrn {v0:v}.8b, {v0:v}.8h, #4",
            "fmov {m}, {v0:d}",
            "cbnz {m}, 6f",
            "5:",
            "mov {idx}, #-1",
            "b 7f",
            "6:",
            "rbit {m}, {m}",
            "clz {m}, {m}",
            "add {p}, {p}, {m}, lsr #2",
            "sub {idx}, {p}, {base}",
            "7:",
            base = in(reg) ptr,
            p = inout(reg) ptr => _,
            rem = inout(reg) len => _,
            needle = in(reg) u32::from(needle),
            m = out(reg) _,
            idx = out(reg) idx,
            splat = out(vreg) _,
            v0 = out(vreg) _,
            v1 = out(vreg) _,
            v2 = out(vreg) _,
            v3 = out(vreg) _,
            t0 = out(vreg) _,
            options(nostack, readonly),
        );
    }

    if idx == usize::MAX { None } else { Some(idx) }
}

#[must_use]
#[inline]
pub fn rfind_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    let len = haystack.len();
    if len == 0 {
        return None;
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if len >= 16 {
        let range = haystack.as_ptr_range();
        // SAFETY: `haystack` is valid for reads of `len >= 16` initialized bytes (`range.start..range.end`).
        #[allow(unsafe_code)]
        return unsafe { rfind_byte_x86(range.start, range.end, len, needle) };
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
    if len >= 16 {
        let range = haystack.as_ptr_range();
        // SAFETY: `haystack` is valid for reads of `len >= 16` initialized bytes (`range.start..range.end`).
        #[allow(unsafe_code)]
        return unsafe { rfind_byte_aarch64(range.start, range.end, len, needle) };
    }

    for (i, &b) in haystack.iter().enumerate().rev() {
        if b == needle {
            return Some(i);
        }
    }

    None
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn rfind_byte_x86(ptr: *const u8, end: *const u8, len: usize, needle: u8) -> Option<usize> {
    let splat = u128::from_ne_bytes([needle; 16]);
    let idx: usize;

    // 64-byte unrolled reverse SSE2 scan (`x86-64-v1` baseline) using `bsr` to find the
    // highest match without reading outside `[ptr..ptr+len]`.
    // SAFETY: `len >= 16` initialized bytes at `ptr`.
    unsafe {
        core::arch::asm!(
            "cmp {rem}, 64",
            "jb 3f",
            "2:",
            "movdqu {v0}, xmmword ptr [{end} - 16]",
            "movdqu {v1}, xmmword ptr [{end} - 32]",
            "movdqu {v2}, xmmword ptr [{end} - 48]",
            "movdqu {v3}, xmmword ptr [{end} - 64]",
            "pcmpeqb {v0}, {splat}",
            "pcmpeqb {v1}, {splat}",
            "pcmpeqb {v2}, {splat}",
            "pcmpeqb {v3}, {splat}",
            "por {v0}, {v1}",
            "por {v2}, {v3}",
            "por {v0}, {v2}",
            "pmovmskb {m0:e}, {v0}",
            "test {m0:e}, {m0:e}",
            "jnz 3f",
            "sub {end}, 64",
            "sub {rem}, 64",
            "cmp {rem}, 64",
            "jae 2b",
            "3:",
            "cmp {rem}, 16",
            "jb 4f",
            "sub {end}, 16",
            "movdqu {v0}, xmmword ptr [{end}]",
            "pcmpeqb {v0}, {splat}",
            "pmovmskb {m0:e}, {v0}",
            "test {m0:e}, {m0:e}",
            "jnz 6f",
            "sub {rem}, 16",
            "jmp 3b",
            "4:",
            "test {rem}, {rem}",
            "jz 5f",
            "mov {end}, {base}",
            "movdqu {v0}, xmmword ptr [{end}]",
            "pcmpeqb {v0}, {splat}",
            "pmovmskb {m0:e}, {v0}",
            "test {m0:e}, {m0:e}",
            "jnz 6f",
            "5:",
            "mov {idx}, -1",
            "jmp 7f",
            "6:",
            "bsr {m0:e}, {m0:e}",
            "sub {end}, {base}",
            "lea {idx}, [{end} + {m0}]",
            "7:",
            base = in(reg) ptr,
            end = inout(reg) end => _,
            rem = inout(reg) len => _,
            splat = in(xmm_reg) splat,
            m0 = out(reg) _,
            idx = out(reg) idx,
            v0 = out(xmm_reg) _,
            v1 = out(xmm_reg) _,
            v2 = out(xmm_reg) _,
            v3 = out(xmm_reg) _,
            options(nostack, readonly),
        );
    }

    if idx == usize::MAX { None } else { Some(idx) }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn rfind_byte_aarch64(
    ptr: *const u8,
    end: *const u8,
    len: usize,
    needle: u8,
) -> Option<usize> {
    let idx: usize;

    // 64-byte unrolled reverse AdvSIMD scan using `shrn` + `clz` to locate the highest match;
    // never reads outside `[ptr..ptr+len]`.
    // SAFETY: `len >= 16` initialized bytes at `ptr`, and `neon` is enabled.
    unsafe {
        core::arch::asm!(
            "dup {splat:v}.16b, {needle:w}",
            "cmp {rem}, #64",
            "b.lo 3f",
            "2:",
            "ldp {v0:q}, {v1:q}, [{end}, #-64]",
            "ldp {v2:q}, {v3:q}, [{end}, #-32]",
            "cmeq {v0:v}.16b, {v0:v}.16b, {splat:v}.16b",
            "cmeq {v1:v}.16b, {v1:v}.16b, {splat:v}.16b",
            "cmeq {v2:v}.16b, {v2:v}.16b, {splat:v}.16b",
            "cmeq {v3:v}.16b, {v3:v}.16b, {splat:v}.16b",
            "orr {v0:v}.16b, {v0:v}.16b, {v1:v}.16b",
            "orr {v2:v}.16b, {v2:v}.16b, {v3:v}.16b",
            "orr {t0:v}.16b, {v0:v}.16b, {v2:v}.16b",
            "umaxp {t0:v}.16b, {t0:v}.16b, {t0:v}.16b",
            "fmov {m}, {t0:d}",
            "cbnz {m}, 3f",
            "sub {end}, {end}, #64",
            "sub {rem}, {rem}, #64",
            "cmp {rem}, #64",
            "b.hs 2b",
            "3:",
            "cmp {rem}, #16",
            "b.lo 4f",
            "ldr {v0:q}, [{end}, #-16]!",
            "cmeq {v0:v}.16b, {v0:v}.16b, {splat:v}.16b",
            "shrn {v0:v}.8b, {v0:v}.8h, #4",
            "fmov {m}, {v0:d}",
            "cbnz {m}, 6f",
            "sub {rem}, {rem}, #16",
            "b 3b",
            "4:",
            "cbz {rem}, 5f",
            "mov {end}, {base}",
            "ldr {v0:q}, [{end}]",
            "cmeq {v0:v}.16b, {v0:v}.16b, {splat:v}.16b",
            "shrn {v0:v}.8b, {v0:v}.8h, #4",
            "fmov {m}, {v0:d}",
            "cbnz {m}, 6f",
            "5:",
            "mov {idx}, #-1",
            "b 7f",
            "6:",
            "clz {m}, {m}",
            "lsr {m}, {m}, #2",
            "mov {idx}, #15",
            "sub {m}, {idx}, {m}",
            "sub {end}, {end}, {base}",
            "add {idx}, {end}, {m}",
            "7:",
            base = in(reg) ptr,
            end = inout(reg) end => _,
            rem = inout(reg) len => _,
            needle = in(reg) u32::from(needle),
            m = out(reg) _,
            idx = out(reg) idx,
            splat = out(vreg) _,
            v0 = out(vreg) _,
            v1 = out(vreg) _,
            v2 = out(vreg) _,
            v3 = out(vreg) _,
            t0 = out(vreg) _,
            options(nostack, readonly),
        );
    }

    if idx == usize::MAX { None } else { Some(idx) }
}

// Loads overlapping head+tail registers before issuing any stores, keeping `0..=32`
// byte copies branchless on overlap direction, immune to `Uninit` poison, and
// pointer-provenance preserving.

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_small_up_to_32_x86(dst: *mut u8, src: *const u8, n: usize) {
    if n >= 16 {
        // SAFETY: `16 <= n <= 32`; both 16-byte loads precede both stores.
        unsafe {
            core::arch::asm!(
                "movups {x0}, xmmword ptr [{src}]",
                "movups {x1}, xmmword ptr [{src} + {n} - 16]",
                "movups xmmword ptr [{dst}], {x0}",
                "movups xmmword ptr [{dst} + {n} - 16], {x1}",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                x0 = out(xmm_reg) _,
                x1 = out(xmm_reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else if n >= 8 {
        // SAFETY: `8 <= n < 16`; both 8-byte loads precede both stores.
        unsafe {
            core::arch::asm!(
                "mov {t0}, qword ptr [{src}]",
                "mov {t1}, qword ptr [{src} + {n} - 8]",
                "mov qword ptr [{dst}], {t0}",
                "mov qword ptr [{dst} + {n} - 8], {t1}",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                t0 = out(reg) _,
                t1 = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else if n >= 4 {
        // SAFETY: `4 <= n < 8`; both 4-byte loads precede both stores.
        unsafe {
            core::arch::asm!(
                "mov {t0:e}, dword ptr [{src}]",
                "mov {t1:e}, dword ptr [{src} + {n} - 4]",
                "mov dword ptr [{dst}], {t0:e}",
                "mov dword ptr [{dst} + {n} - 4], {t1:e}",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                t0 = out(reg) _,
                t1 = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else if n > 0 {
        let mid = n >> 1;
        // SAFETY: `1 <= n <= 3`; `{0, n >> 1, n - 1}` covers `0..n` and loads precede stores.
        unsafe {
            core::arch::asm!(
                "mov {b0}, byte ptr [{src}]",
                "mov {b1}, byte ptr [{src} + {mid}]",
                "mov {b2}, byte ptr [{src} + {n} - 1]",
                "mov byte ptr [{dst}], {b0}",
                "mov byte ptr [{dst} + {mid}], {b1}",
                "mov byte ptr [{dst} + {n} - 1], {b2}",
                src = in(reg) src,
                dst = in(reg) dst,
                mid = in(reg) mid,
                n = in(reg) n,
                b0 = out(reg_byte) _,
                b1 = out(reg_byte) _,
                b2 = out(reg_byte) _,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_small_lt16_aarch64(dst: *mut u8, src: *const u8, n: usize) {
    if n >= 8 {
        // SAFETY: `8 <= n < 16`; both 8-byte loads precede both stores.
        unsafe {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldr {t0}, [{src}]",
                "ldur {t1}, [{se}, #-8]",
                "str {t0}, [{dst}]",
                "stur {t1}, [{de}, #-8]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                t0 = out(reg) _,
                t1 = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else if n >= 4 {
        // SAFETY: `4 <= n < 8`; both 4-byte loads precede both stores.
        unsafe {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldr {t0:w}, [{src}]",
                "ldur {t1:w}, [{se}, #-4]",
                "str {t0:w}, [{dst}]",
                "stur {t1:w}, [{de}, #-4]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                t0 = out(reg) _,
                t1 = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else if n > 0 {
        let mid = n >> 1;
        // SAFETY: `1 <= n <= 3`; loads precede stores.
        unsafe {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldrb {b0:w}, [{src}]",
                "ldrb {b1:w}, [{src}, {mid}]",
                "ldurb {b2:w}, [{se}, #-1]",
                "strb {b0:w}, [{dst}]",
                "strb {b1:w}, [{dst}, {mid}]",
                "sturb {b2:w}, [{de}, #-1]",
                src = in(reg) src,
                dst = in(reg) dst,
                mid = in(reg) mid,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                b0 = out(reg) _,
                b1 = out(reg) _,
                b2 = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_small_up_to_32_aarch64(dst: *mut u8, src: *const u8, n: usize) {
    if n >= 16 {
        #[cfg(target_feature = "neon")]
        // SAFETY: `16 <= n <= 32`; both 16-byte loads precede both stores.
        unsafe {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldr {v0:q}, [{src}]",
                "ldur {v1:q}, [{se}, #-16]",
                "str {v0:q}, [{dst}]",
                "stur {v1:q}, [{de}, #-16]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                v0 = out(vreg) _,
                v1 = out(vreg) _,
                options(nostack, preserves_flags),
            );
        }

        #[cfg(not(target_feature = "neon"))]
        // SAFETY: `16 <= n <= 32`; all four 8-byte GPR loads precede stores.
        unsafe {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldp {a0}, {a1}, [{src}]",
                "ldp {b0}, {b1}, [{se}, #-16]",
                "stp {a0}, {a1}, [{dst}]",
                "stp {b0}, {b1}, [{de}, #-16]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                a0 = out(reg) _,
                a1 = out(reg) _,
                b0 = out(reg) _,
                b1 = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else {
        // SAFETY: `0 <= n < 16`.
        unsafe {
            copy_small_lt16_aarch64(dst, src, n);
        }
    }
}

/// Disjoint copy (`n > 0`) on `AArch64` (`memcpy` fast path).
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline]
#[allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::multiple_unsafe_ops_per_block
)]
unsafe fn copy_disjoint_aarch64(dst: *mut u8, src: *const u8, n: usize) {
    #[cfg(target_feature = "neon")]
    // SAFETY: `n > 0` and `[dst..dst+n]` does not overlap `[src..src+n]`.
    // Explicit caller-saved SIMD registers (`v0..v7`) guarantee zero `d8..d15` spills.
    unsafe {
        if n < 64 {
            if n >= 32 {
                core::arch::asm!(
                    "add {se}, {src}, {n}",
                    "add {de}, {dst}, {n}",
                    "ldp q0, q1, [{src}]",
                    "ldp q2, q3, [{se}, #-32]",
                    "stp q0, q1, [{dst}]",
                    "stp q2, q3, [{de}, #-32]",
                    src = in(reg) src,
                    dst = in(reg) dst,
                    n = in(reg) n,
                    se = out(reg) _,
                    de = out(reg) _,
                    out("v0") _,
                    out("v1") _,
                    out("v2") _,
                    out("v3") _,
                    options(nostack, preserves_flags),
                );
            } else if n >= 16 {
                core::arch::asm!(
                    "add {se}, {src}, {n}",
                    "add {de}, {dst}, {n}",
                    "ldr q0, [{src}]",
                    "ldur q1, [{se}, #-16]",
                    "str q0, [{dst}]",
                    "stur q1, [{de}, #-16]",
                    src = in(reg) src,
                    dst = in(reg) dst,
                    n = in(reg) n,
                    se = out(reg) _,
                    de = out(reg) _,
                    out("v0") _,
                    out("v1") _,
                    options(nostack, preserves_flags),
                );
            } else {
                copy_small_lt16_aarch64(dst, src, n);
            }
            return;
        }

        if n <= 128 {
            if n == 64 {
                core::arch::asm!(
                    "ldp q0, q1, [{src}]",
                    "ldp q2, q3, [{src}, #32]",
                    "stp q0, q1, [{dst}]",
                    "stp q2, q3, [{dst}, #32]",
                    src = in(reg) src,
                    dst = in(reg) dst,
                    out("v0") _,
                    out("v1") _,
                    out("v2") _,
                    out("v3") _,
                    options(nostack, preserves_flags),
                );
            } else if n <= 96 {
                core::arch::asm!(
                    "add {se}, {src}, {n}",
                    "add {de}, {dst}, {n}",
                    "ldp q0, q1, [{src}]",
                    "ldp q2, q3, [{src}, #32]",
                    "ldp q4, q5, [{se}, #-32]",
                    "stp q0, q1, [{dst}]",
                    "stp q2, q3, [{dst}, #32]",
                    "stp q4, q5, [{de}, #-32]",
                    src = in(reg) src,
                    dst = in(reg) dst,
                    n = in(reg) n,
                    se = out(reg) _,
                    de = out(reg) _,
                    out("v0") _,
                    out("v1") _,
                    out("v2") _,
                    out("v3") _,
                    out("v4") _,
                    out("v5") _,
                    options(nostack, preserves_flags),
                );
            } else {
                core::arch::asm!(
                    "add {se}, {src}, {n}",
                    "add {de}, {dst}, {n}",
                    "ldp q0, q1, [{src}]",
                    "ldp q2, q3, [{src}, #32]",
                    "ldp q4, q5, [{se}, #-64]",
                    "ldp q6, q7, [{se}, #-32]",
                    "stp q0, q1, [{dst}]",
                    "stp q2, q3, [{dst}, #32]",
                    "stp q4, q5, [{de}, #-64]",
                    "stp q6, q7, [{de}, #-32]",
                    src = in(reg) src,
                    dst = in(reg) dst,
                    n = in(reg) n,
                    se = out(reg) _,
                    de = out(reg) _,
                    out("v0") _,
                    out("v1") _,
                    out("v2") _,
                    out("v3") _,
                    out("v4") _,
                    out("v5") _,
                    out("v6") _,
                    out("v7") _,
                    options(nostack, preserves_flags),
                );
            }
            return;
        }

        // `n >= 128 KiB`: align `d` to 128 B (full cache line) and stream 128 B/iter with
        // `ldnp`/`stnp` so each iteration emits a full 128 B non-temporal cache-line write.
        if n >= 131_072 {
            core::arch::asm!(
                "add {se}, {s}, {n}",
                "add {de}, {d}, {n}",
                "and {tmp}, {d}, #127",
                "cbz {tmp}, 0f",
                "ldp q0, q1, [{s}]",
                "ldp q2, q3, [{s}, #32]",
                "ldp q4, q5, [{s}, #64]",
                "ldp q6, q7, [{s}, #96]",
                "stp q0, q1, [{d}]",
                "stp q2, q3, [{d}, #32]",
                "stp q4, q5, [{d}, #64]",
                "stp q6, q7, [{d}, #96]",
                "mov {limit}, #128",
                "sub {tmp}, {limit}, {tmp}",
                "add {d}, {d}, {tmp}",
                "add {s}, {s}, {tmp}",
                "0:",
                "sub {limit}, {de}, #128",
                ".p2align 4",
                "2:",
                "ldnp q0, q1, [{s}]",
                "ldnp q2, q3, [{s}, #32]",
                "ldnp q4, q5, [{s}, #64]",
                "ldnp q6, q7, [{s}, #96]",
                "stnp q0, q1, [{d}]",
                "stnp q2, q3, [{d}, #32]",
                "stnp q4, q5, [{d}, #64]",
                "stnp q6, q7, [{d}, #96]",
                "add {s}, {s}, #128",
                "add {d}, {d}, #128",
                "cmp {d}, {limit}",
                "b.ls 2b",
                "cmp {d}, {de}",
                "b.eq 3f",
                "ldp q0, q1, [{se}, #-128]",
                "ldp q2, q3, [{se}, #-96]",
                "ldp q4, q5, [{se}, #-64]",
                "ldp q6, q7, [{se}, #-32]",
                "stp q0, q1, [{de}, #-128]",
                "stp q2, q3, [{de}, #-96]",
                "stp q4, q5, [{de}, #-64]",
                "stp q6, q7, [{de}, #-32]",
                "3:",
                s = inout(reg) src => _,
                d = inout(reg) dst => _,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                limit = out(reg) _,
                tmp = out(reg) _,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                out("v4") _,
                out("v5") _,
                out("v6") _,
                out("v7") _,
                options(nostack),
            );
            return;
        }

        // `64 KiB <= n < 128 KiB`: align `d` to 64 B only when unaligned, then stream 64 B/iter
        // with non-temporal `stnp` (keeping `src` hot in L1D).
        if n >= 65_536 {
            core::arch::asm!(
                "add {se}, {s}, {n}",
                "add {de}, {d}, {n}",
                "and {tmp}, {d}, #63",
                "cbz {tmp}, 0f",
                "ldp q0, q1, [{s}]",
                "ldp q2, q3, [{s}, #32]",
                "stp q0, q1, [{d}]",
                "stp q2, q3, [{d}, #32]",
                "mov {limit}, #64",
                "sub {tmp}, {limit}, {tmp}",
                "add {d}, {d}, {tmp}",
                "add {s}, {s}, {tmp}",
                "0:",
                "sub {limit}, {de}, #64",
                ".p2align 4",
                "2:",
                "ldp q0, q1, [{s}]",
                "ldp q2, q3, [{s}, #32]",
                "stnp q0, q1, [{d}]",
                "stnp q2, q3, [{d}, #32]",
                "add {s}, {s}, #64",
                "add {d}, {d}, #64",
                "cmp {d}, {limit}",
                "b.ls 2b",
                "cmp {d}, {de}",
                "b.eq 3f",
                "ldp q0, q1, [{se}, #-64]",
                "ldp q2, q3, [{se}, #-32]",
                "stp q0, q1, [{de}, #-64]",
                "stp q2, q3, [{de}, #-32]",
                "3:",
                s = inout(reg) src => _,
                d = inout(reg) dst => _,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                limit = out(reg) _,
                tmp = out(reg) _,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                options(nostack),
            );
            return;
        }

        // `129 <= n < 65_536`: software-pipelined 64 B interleaved post-index `stp`/`ldp`,
        // loading the final 64 B tail at the end (`dst` and `src` are disjoint).
        core::arch::asm!(
            "add {se}, {s}, {n}",
            "add {de}, {d}, {n}",
            "ldp q0, q1, [{s}], #32",
            "ldp q2, q3, [{s}], #32",
            "sub {limit}, {de}, #128",
            ".p2align 4",
            "2:",
            "stp q0, q1, [{d}], #32",
            "ldp q0, q1, [{s}], #32",
            "stp q2, q3, [{d}], #32",
            "ldp q2, q3, [{s}], #32",
            "cmp {d}, {limit}",
            "b.lo 2b",
            "stp q0, q1, [{d}], #32",
            "stp q2, q3, [{d}], #32",
            "ldp q0, q1, [{se}, #-64]",
            "ldp q2, q3, [{se}, #-32]",
            "stp q0, q1, [{de}, #-64]",
            "stp q2, q3, [{de}, #-32]",
            s = inout(reg) src => _,
            d = inout(reg) dst => _,
            n = in(reg) n,
            se = out(reg) _,
            de = out(reg) _,
            limit = out(reg) _,
            out("v0") _,
            out("v1") _,
            out("v2") _,
            out("v3") _,
            options(nostack),
        );
    }

    #[cfg(not(target_feature = "neon"))]
    // SAFETY: GPR fallback.
    unsafe {
        if n <= 32 {
            copy_small_up_to_32_aarch64(dst, src, n);
        } else {
            copy_large_forward_aarch64(dst, src, n);
        }
    }
}

/// Forward large copy (`n > 32`) on `AArch64`; valid for both `memcpy` and forward `memmove` (`dst < src`).
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline]
#[allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::multiple_unsafe_ops_per_block
)]
unsafe fn copy_large_forward_aarch64(dst: *mut u8, src: *const u8, n: usize) {
    #[cfg(target_feature = "neon")]
    // SAFETY: `n > 32`, and `dst` does not lie in `(src..src + n)`.
    // Explicit caller-saved SIMD registers (`v0..v7`, `v16..v19`) guarantee zero `d8..d15` spills.
    unsafe {
        if n <= 64 {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldp q0, q1, [{src}]",
                "ldp q2, q3, [{se}, #-32]",
                "stp q0, q1, [{dst}]",
                "stp q2, q3, [{de}, #-32]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                options(nostack, preserves_flags),
            );
            return;
        }

        if n <= 128 {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldp q0, q1, [{src}]",
                "ldp q2, q3, [{src}, #32]",
                "ldp q4, q5, [{se}, #-64]",
                "ldp q6, q7, [{se}, #-32]",
                "stp q0, q1, [{dst}]",
                "stp q2, q3, [{dst}, #32]",
                "stp q4, q5, [{de}, #-64]",
                "stp q6, q7, [{de}, #-32]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                se = out(reg) _,
                de = out(reg) _,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                out("v4") _,
                out("v5") _,
                out("v6") _,
                out("v7") _,
                options(nostack, preserves_flags),
            );
            return;
        }

        // `n > 128`: pre-load final 64 bytes (`q16..q19`) before any stores so overlap-safe
        // forward `memmove` (`dst < src`) and `memcpy` both finish cleanly with zero byte/16B loop.
        // For `n >= 64 KiB`, align `d` to 64 B and use software-pipelined non-temporal `stnp` to
        // eliminate Read-For-Ownership cache-line traffic when `src + dst` exceeds L1D.
        if n >= 65_536 {
            core::arch::asm!(
                "add {se}, {src}, {n}",
                "add {de}, {dst}, {n}",
                "ldp q16, q17, [{se}, #-64]",
                "ldp q18, q19, [{se}, #-32]",
                "ldp q0, q1, [{src}]",
                "ldp q2, q3, [{src}, #32]",
                "stp q0, q1, [{dst}]",
                "stp q2, q3, [{dst}, #32]",
                "and {tmp}, {dst}, #63",
                "mov {s}, #64",
                "sub {tmp}, {s}, {tmp}",
                "add {d}, {dst}, {tmp}",
                "add {s}, {src}, {tmp}",
                "ldp q0, q1, [{s}]",
                "ldp q2, q3, [{s}, #32]",
                "add {s}, {s}, #64",
                "sub {limit}, {de}, #128",
                ".p2align 4",
                "2:",
                "stnp q0, q1, [{d}]",
                "ldp q0, q1, [{s}]",
                "stnp q2, q3, [{d}, #32]",
                "ldp q2, q3, [{s}, #32]",
                "add {d}, {d}, #64",
                "add {s}, {s}, #64",
                "cmp {d}, {limit}",
                "b.lo 2b",
                "stnp q0, q1, [{d}]",
                "stnp q2, q3, [{d}, #32]",
                "stp q16, q17, [{de}, #-64]",
                "stp q18, q19, [{de}, #-32]",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                s = out(reg) _,
                d = out(reg) _,
                se = out(reg) _,
                de = out(reg) _,
                limit = out(reg) _,
                tmp = out(reg) _,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                out("v16") _,
                out("v17") _,
                out("v18") _,
                out("v19") _,
                options(nostack),
            );
            return;
        }

        // `129 <= n < 65_536`: software-pipelined 64 B interleaved post-index `stp`/`ldp`.
        core::arch::asm!(
            "add {se}, {s}, {n}",
            "add {de}, {d}, {n}",
            "ldp q16, q17, [{se}, #-64]",
            "ldp q18, q19, [{se}, #-32]",
            "ldp q0, q1, [{s}], #32",
            "ldp q2, q3, [{s}], #32",
            "sub {limit}, {de}, #128",
            ".p2align 4",
            "2:",
            "stp q0, q1, [{d}], #32",
            "ldp q0, q1, [{s}], #32",
            "stp q2, q3, [{d}], #32",
            "ldp q2, q3, [{s}], #32",
            "cmp {d}, {limit}",
            "b.lo 2b",
            "stp q0, q1, [{d}], #32",
            "stp q2, q3, [{d}], #32",
            "stp q16, q17, [{de}, #-64]",
            "stp q18, q19, [{de}, #-32]",
            s = inout(reg) src => _,
            d = inout(reg) dst => _,
            n = in(reg) n,
            se = out(reg) _,
            de = out(reg) _,
            limit = out(reg) _,
            out("v0") _,
            out("v1") _,
            out("v2") _,
            out("v3") _,
            out("v16") _,
            out("v17") _,
            out("v18") _,
            out("v19") _,
            options(nostack),
        );
    }

    #[cfg(not(target_feature = "neon"))]
    // SAFETY: GPR fallback for `-neon` targets with identical overlap-safe ordering.
    unsafe {
        core::arch::asm!(
            "add {se}, {src}, {rem}",
            "add {de}, {dst}, {rem}",
            "ldp {t0}, {t1}, [{se}, #-16]",
            "2:",
            "ldp {a0}, {a1}, [{s}], #16",
            "stp {a0}, {a1}, [{d}], #16",
            "sub {rem}, {rem}, #16",
            "cmp {rem}, #16",
            "b.hi 2b",
            "stp {t0}, {t1}, [{de}, #-16]",
            src = in(reg) src,
            dst = in(reg) dst,
            s = inout(reg) src => _,
            d = inout(reg) dst => _,
            rem = inout(reg) n => _,
            se = out(reg) _,
            de = out(reg) _,
            t0 = out(reg) _,
            t1 = out(reg) _,
            a0 = out(reg) _,
            a1 = out(reg) _,
            options(nostack),
        );
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_nonoverlapping_x86(dst: *mut u8, src: *const u8, n: usize) {
    if n <= 32 {
        // SAFETY: Valid `n`-byte ranges.
        unsafe {
            copy_small_up_to_32_x86(dst, src, n);
        }
    } else if n <= 64 {
        // Overlapping front+back 32-byte SSE2 loads/stores handle `33..=64` branchlessly.
        // SAFETY: `33 <= n <= 64`; all 4 loads precede all 4 stores.
        unsafe {
            core::arch::asm!(
                "movups {x0}, xmmword ptr [{src}]",
                "movups {x1}, xmmword ptr [{src} + 16]",
                "movups {x2}, xmmword ptr [{src} + {n} - 32]",
                "movups {x3}, xmmword ptr [{src} + {n} - 16]",
                "movups xmmword ptr [{dst}], {x0}",
                "movups xmmword ptr [{dst} + 16], {x1}",
                "movups xmmword ptr [{dst} + {n} - 32], {x2}",
                "movups xmmword ptr [{dst} + {n} - 16], {x3}",
                src = in(reg) src,
                dst = in(reg) dst,
                n = in(reg) n,
                x0 = out(xmm_reg) _,
                x1 = out(xmm_reg) _,
                x2 = out(xmm_reg) _,
                x3 = out(xmm_reg) _,
                options(nostack, preserves_flags),
            );
        }
    } else if n <= 2048 {
        // 64-byte unrolled SSE2 copy + overlapping 64-byte tail avoids `rep movsb`
        // microcode startup on medium L1-resident copies.
        // SAFETY: `n >= 65` non-overlapping `[src..src+n]` and `[dst..dst+n]`.
        unsafe {
            core::arch::asm!(
                "lea {se}, [{s} + {rem}]",
                "lea {de}, [{d} + {rem}]",
                "2:",
                "movups {x0}, xmmword ptr [{s}]",
                "movups {x1}, xmmword ptr [{s} + 16]",
                "movups {x2}, xmmword ptr [{s} + 32]",
                "movups {x3}, xmmword ptr [{s} + 48]",
                "movups xmmword ptr [{d}], {x0}",
                "movups xmmword ptr [{d} + 16], {x1}",
                "movups xmmword ptr [{d} + 32], {x2}",
                "movups xmmword ptr [{d} + 48], {x3}",
                "add {s}, 64",
                "add {d}, 64",
                "sub {rem}, 64",
                "cmp {rem}, 64",
                "ja 2b",
                "movups {x0}, xmmword ptr [{se} - 64]",
                "movups {x1}, xmmword ptr [{se} - 48]",
                "movups {x2}, xmmword ptr [{se} - 32]",
                "movups {x3}, xmmword ptr [{se} - 16]",
                "movups xmmword ptr [{de} - 64], {x0}",
                "movups xmmword ptr [{de} - 48], {x1}",
                "movups xmmword ptr [{de} - 32], {x2}",
                "movups xmmword ptr [{de} - 16], {x3}",
                s = inout(reg) src => _,
                d = inout(reg) dst => _,
                rem = inout(reg) n => _,
                se = out(reg) _,
                de = out(reg) _,
                x0 = out(xmm_reg) _,
                x1 = out(xmm_reg) _,
                x2 = out(xmm_reg) _,
                x3 = out(xmm_reg) _,
                options(nostack),
            );
        }
    } else {
        // Hardware fast-string copy (`rep movsb`, ERMSB / FSRM accelerated) for `> 2 KiB`.
        // SAFETY: Valid non-overlapping `[src..src+n]` and `[dst..dst+n]`, and `DF == 0`.
        unsafe {
            core::arch::asm!(
                "rep movsb",
                inout("rcx") n => _,
                inout("rdi") dst => _,
                inout("rsi") src => _,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// Copies `n` non-overlapping bytes from `src` to `dst` and returns `dst`.
///
/// # Safety
///
/// If `n > 0`, `src` must be valid for reads of `n` bytes, `dst` must be valid for
/// writes of `n` bytes, and the two regions must not overlap.
#[inline]
#[doc(hidden)]
#[allow(unsafe_code, clippy::missing_const_for_fn)]
pub unsafe fn copy_nonoverlapping_bytes(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if n == 0 {
        return dst;
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: Valid non-overlapping `n`-byte ranges.
        unsafe {
            copy_nonoverlapping_x86(dst, src, n);
        }

        dst
    }

    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        // SAFETY: Valid non-overlapping `n`-byte ranges.
        unsafe {
            copy_disjoint_aarch64(dst, src, n);
        }

        dst
    }

    #[cfg(miri)]
    {
        // Preserves both `Uninit` byte state and strict pointer provenance in Miri.
        // SAFETY: Non-overlapping valid ranges of `n` `MaybeUninit<u8>` bytes.
        unsafe {
            ptr::copy_nonoverlapping(
                src.cast::<MaybeUninit<u8>>(),
                dst.cast::<MaybeUninit<u8>>(),
                n,
            );
        }

        dst
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", miri)))]
    {
        let mut i = 0usize;
        let s = src.cast::<MaybeUninit<u8>>();
        let d = dst.cast::<MaybeUninit<u8>>();

        while i < n {
            // SAFETY: `i < n` within `s`.
            let sp = unsafe { s.add(i) };
            // SAFETY: `sp` is readable.
            let val = unsafe { ptr::read(sp) };
            // SAFETY: `i < n` within `d`.
            let dp = unsafe { d.add(i) };
            // SAFETY: `dp` is writable.
            unsafe {
                ptr::write(dp, val);
            }

            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            // SAFETY: Prevents lowering to recursive `memcpy`.
            unsafe {
                core::arch::asm!("", options(nomem, nostack, preserves_flags));
            }

            i = i.wrapping_add(1);
        }

        dst
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_overlapping_x86(dst: *mut u8, src: *const u8, n: usize) {
    if n <= 32 {
        // SAFETY: Valid `1..=32` byte ranges; all loads precede all stores.
        unsafe {
            copy_small_up_to_32_x86(dst, src, n);
        }

        return;
    }

    let dst_addr = dst.addr();
    let src_addr = src.addr();

    if dst_addr > src_addr && dst_addr - src_addr < n {
        // Backward overlap (`n > 32`): save `[src..src+16]` in `head`, copy 64-byte blocks from
        // the end issuing all 4 loads before all 4 stores (avoiding store-to-load forwarding
        // stalls on small shifts like `dst = src + 1`), then 16-byte tail steps, then `head`.
        // SAFETY: `n > 32` and `dst > src` keep uncopied `< src + rem` untouched.
        unsafe {
            core::arch::asm!(
                "movups {head}, xmmword ptr [{src}]",
                "cmp {rem}, 64",
                "jbe 3f",
                "2:",
                "movups {x0}, xmmword ptr [{src} + {rem} - 16]",
                "movups {x1}, xmmword ptr [{src} + {rem} - 32]",
                "movups {x2}, xmmword ptr [{src} + {rem} - 48]",
                "movups {x3}, xmmword ptr [{src} + {rem} - 64]",
                "movups xmmword ptr [{dst} + {rem} - 16], {x0}",
                "movups xmmword ptr [{dst} + {rem} - 32], {x1}",
                "movups xmmword ptr [{dst} + {rem} - 48], {x2}",
                "movups xmmword ptr [{dst} + {rem} - 64], {x3}",
                "sub {rem}, 64",
                "cmp {rem}, 64",
                "ja 2b",
                "3:",
                "cmp {rem}, 16",
                "jbe 5f",
                "4:",
                "movups {x0}, xmmword ptr [{src} + {rem} - 16]",
                "movups xmmword ptr [{dst} + {rem} - 16], {x0}",
                "sub {rem}, 16",
                "cmp {rem}, 16",
                "ja 4b",
                "5:",
                "movups xmmword ptr [{dst}], {head}",
                src = in(reg) src,
                dst = in(reg) dst,
                rem = inout(reg) n => _,
                head = out(xmm_reg) _,
                x0 = out(xmm_reg) _,
                x1 = out(xmm_reg) _,
                x2 = out(xmm_reg) _,
                x3 = out(xmm_reg) _,
                options(nostack),
            );
        }
    } else {
        // Forward `rep movsb` is architecturally defined when `dst < src` or disjoint.
        // SAFETY: Valid `[src..src+n]` and `[dst..dst+n]`, `dst` not in `(src..src+n)`, `DF == 0`.
        unsafe {
            core::arch::asm!(
                "rep movsb",
                inout("rcx") n => _,
                inout("rdi") dst => _,
                inout("rsi") src => _,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_overlapping_aarch64(dst: *mut u8, src: *const u8, n: usize) {
    if n <= 32 {
        // SAFETY: Valid `1..=32` byte ranges; all loads precede all stores.
        unsafe {
            copy_small_up_to_32_aarch64(dst, src, n);
        }

        return;
    }

    let dst_addr = dst.addr();
    let src_addr = src.addr();

    if dst_addr > src_addr && dst_addr - src_addr < n {
        #[cfg(target_feature = "neon")]
        // SAFETY: `n > 32` backward overlap; saves `head` (`[src..src+16]`) first and
        // steps down from `src + n` / `dst + n` in 64-byte and 16-byte chunks.
        unsafe {
            core::arch::asm!(
                "ldr {head:q}, [{src}]",
                "add {se}, {src}, {rem}",
                "add {de}, {dst}, {rem}",
                "cmp {rem}, #64",
                "b.ls 3f",
                "2:",
                "sub {se}, {se}, #64",
                "sub {de}, {de}, #64",
                "ldp {v0:q}, {v1:q}, [{se}]",
                "ldp {v2:q}, {v3:q}, [{se}, #32]",
                "stp {v0:q}, {v1:q}, [{de}]",
                "stp {v2:q}, {v3:q}, [{de}, #32]",
                "sub {rem}, {rem}, #64",
                "cmp {rem}, #64",
                "b.hi 2b",
                "3:",
                "cmp {rem}, #16",
                "b.ls 5f",
                "4:",
                "ldr {v0:q}, [{se}, #-16]!",
                "str {v0:q}, [{de}, #-16]!",
                "sub {rem}, {rem}, #16",
                "cmp {rem}, #16",
                "b.hi 4b",
                "5:",
                "str {head:q}, [{dst}]",
                src = in(reg) src,
                dst = in(reg) dst,
                rem = inout(reg) n => _,
                se = out(reg) _,
                de = out(reg) _,
                head = out(vreg) _,
                v0 = out(vreg) _,
                v1 = out(vreg) _,
                v2 = out(vreg) _,
                v3 = out(vreg) _,
                options(nostack),
            );
        }

        #[cfg(not(target_feature = "neon"))]
        // SAFETY: GPR backward copy fallback for `-neon` targets.
        unsafe {
            core::arch::asm!(
                "ldp {h0}, {h1}, [{src}]",
                "add {se}, {src}, {rem}",
                "add {de}, {dst}, {rem}",
                "2:",
                "ldp {a0}, {a1}, [{se}, #-16]!",
                "stp {a0}, {a1}, [{de}, #-16]!",
                "sub {rem}, {rem}, #16",
                "cmp {rem}, #16",
                "b.hi 2b",
                "stp {h0}, {h1}, [{dst}]",
                src = in(reg) src,
                dst = in(reg) dst,
                rem = inout(reg) n => _,
                se = out(reg) _,
                de = out(reg) _,
                h0 = out(reg) _,
                h1 = out(reg) _,
                a0 = out(reg) _,
                a1 = out(reg) _,
                options(nostack),
            );
        }
    } else {
        // SAFETY: `dst` does not lie in `(src..src+n)`.
        unsafe {
            copy_large_forward_aarch64(dst, src, n);
        }
    }
}

/// Copies `n` potentially overlapping bytes from `src` to `dst` and returns `dst`.
///
/// # Safety
///
/// If `n > 0`, `src` must be valid for reads of `n` bytes and `dst` must be valid
/// for writes of `n` bytes.
#[inline]
#[allow(unsafe_code)]
unsafe fn copy_overlapping_bytes(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if n == 0 || ptr::eq(dst.cast_const(), src) {
        return dst;
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: Valid `n`-byte ranges.
        unsafe {
            copy_overlapping_x86(dst, src, n);
        }

        dst
    }

    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        // SAFETY: Valid `n`-byte ranges.
        unsafe {
            copy_overlapping_aarch64(dst, src, n);
        }

        dst
    }

    #[cfg(miri)]
    {
        // Preserves `Uninit` padding and pointer provenance across arbitrary overlap in Miri.
        // SAFETY: Both `[src..src+n]` and `[dst..dst+n]` are valid for `n` bytes.
        unsafe {
            ptr::copy(
                src.cast::<MaybeUninit<u8>>(),
                dst.cast::<MaybeUninit<u8>>(),
                n,
            );
        }

        dst
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", miri)))]
    {
        let s = src.cast::<MaybeUninit<u8>>();
        let d = dst.cast::<MaybeUninit<u8>>();

        if dst.addr() > src.addr() && dst.addr() - src.addr() < n {
            let mut i = n;
            while i > 0 {
                i -= 1;
                // SAFETY: `i < n` within `s`.
                let sp = unsafe { s.add(i) };
                // SAFETY: `sp` is readable.
                let val = unsafe { ptr::read(sp) };
                // SAFETY: `i < n` within `d`.
                let dp = unsafe { d.add(i) };
                // SAFETY: Backward order preserves uncopied source bytes.
                unsafe {
                    ptr::write(dp, val);
                }

                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                // SAFETY: Prevents lowering to recursive `memmove`.
                unsafe {
                    core::arch::asm!("", options(nomem, nostack, preserves_flags));
                }
            }
        } else {
            let mut i = 0usize;
            while i < n {
                // SAFETY: `i < n` within `s`.
                let sp = unsafe { s.add(i) };
                // SAFETY: `sp` is readable.
                let val = unsafe { ptr::read(sp) };
                // SAFETY: `i < n` within `d`.
                let dp = unsafe { d.add(i) };
                // SAFETY: Forward order preserves uncopied source bytes.
                unsafe {
                    ptr::write(dp, val);
                }

                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                // SAFETY: Prevents lowering to recursive `memmove`.
                unsafe {
                    core::arch::asm!("", options(nomem, nostack, preserves_flags));
                }

                i = i.wrapping_add(1);
            }
        }

        dst
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn fill_small_up_to_32_x86(dst: *mut u8, byte: u8, n: usize) {
    let w8 = u64::from(byte).wrapping_mul(0x0101_0101_0101_0101);
    if n >= 16 {
        let w16 = u128::from(w8) | (u128::from(w8) << 64);
        // SAFETY: `16 <= n <= 32` writable at `dst`.
        unsafe {
            core::arch::asm!(
                "movups xmmword ptr [{dst}], {v}",
                "movups xmmword ptr [{dst} + {n} - 16], {v}",
                dst = in(reg) dst,
                n = in(reg) n,
                v = in(xmm_reg) w16,
                options(nostack, preserves_flags),
            );
        }
    } else if n >= 8 {
        // SAFETY: `8 <= n < 16` writable at `dst`.
        unsafe {
            core::arch::asm!(
                "mov qword ptr [{dst}], {w}",
                "mov qword ptr [{dst} + {n} - 8], {w}",
                dst = in(reg) dst,
                n = in(reg) n,
                w = in(reg) w8,
                options(nostack, preserves_flags),
            );
        }
    } else if n >= 4 {
        // SAFETY: `4 <= n < 8` writable at `dst`.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [{dst}], {w:e}",
                "mov dword ptr [{dst} + {n} - 4], {w:e}",
                dst = in(reg) dst,
                n = in(reg) n,
                w = in(reg) w8,
                options(nostack, preserves_flags),
            );
        }
    } else {
        let mid = n >> 1;
        // SAFETY: `1 <= n <= 3` writable at `dst`.
        unsafe {
            core::arch::asm!(
                "mov byte ptr [{dst}], {b}",
                "mov byte ptr [{dst} + {mid}], {b}",
                "mov byte ptr [{dst} + {n} - 1], {b}",
                dst = in(reg) dst,
                mid = in(reg) mid,
                n = in(reg) n,
                b = in(reg_byte) byte,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn fill_bytes_x86(dst: *mut u8, byte: u8, n: usize) {
    if n <= 32 {
        // SAFETY: `1 <= n <= 32` writable at `dst`.
        unsafe {
            fill_small_up_to_32_x86(dst, byte, n);
        }
    } else if n <= 64 {
        let w8 = u64::from(byte).wrapping_mul(0x0101_0101_0101_0101);
        let w16 = u128::from(w8) | (u128::from(w8) << 64);
        // SAFETY: `33 <= n <= 64` writable at `dst`.
        unsafe {
            core::arch::asm!(
                "movups xmmword ptr [{dst}], {v}",
                "movups xmmword ptr [{dst} + 16], {v}",
                "movups xmmword ptr [{dst} + {n} - 32], {v}",
                "movups xmmword ptr [{dst} + {n} - 16], {v}",
                dst = in(reg) dst,
                n = in(reg) n,
                v = in(xmm_reg) w16,
                options(nostack, preserves_flags),
            );
        }
    } else if n <= 2048 {
        let w8 = u64::from(byte).wrapping_mul(0x0101_0101_0101_0101);
        let w16 = u128::from(w8) | (u128::from(w8) << 64);
        // SAFETY: `65 <= n <= 2048` writable at `dst`.
        unsafe {
            core::arch::asm!(
                "lea {de}, [{d} + {rem}]",
                "2:",
                "movups xmmword ptr [{d}], {v}",
                "movups xmmword ptr [{d} + 16], {v}",
                "movups xmmword ptr [{d} + 32], {v}",
                "movups xmmword ptr [{d} + 48], {v}",
                "add {d}, 64",
                "sub {rem}, 64",
                "cmp {rem}, 64",
                "ja 2b",
                "movups xmmword ptr [{de} - 64], {v}",
                "movups xmmword ptr [{de} - 48], {v}",
                "movups xmmword ptr [{de} - 32], {v}",
                "movups xmmword ptr [{de} - 16], {v}",
                d = inout(reg) dst => _,
                rem = inout(reg) n => _,
                de = out(reg) _,
                v = in(xmm_reg) w16,
                options(nostack),
            );
        }
    } else {
        // SAFETY: `[dst..dst+n]` is writable and `DF == 0`.
        unsafe {
            core::arch::asm!(
                "rep stosb",
                inout("rcx") n => _,
                inout("rdi") dst => _,
                in("al") byte,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline]
#[allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::multiple_unsafe_ops_per_block
)]
unsafe fn fill_bytes_aarch64(dst: *mut u8, byte: u8, n: usize) {
    #[cfg(target_feature = "neon")]
    // SAFETY: `n > 0` writable at `dst`; binary split at 64 B minimizes taken branches.
    unsafe {
        if n < 64 {
            if n >= 32 {
                core::arch::asm!(
                    "dup v0.16b, {b:w}",
                    "add {de}, {dst}, {n}",
                    "stp q0, q0, [{dst}]",
                    "stp q0, q0, [{de}, #-32]",
                    dst = in(reg) dst,
                    n = in(reg) n,
                    b = in(reg) u32::from(byte),
                    de = out(reg) _,
                    out("v0") _,
                    options(nostack, preserves_flags),
                );
            } else if n >= 16 {
                core::arch::asm!(
                    "dup v0.16b, {b:w}",
                    "add {de}, {dst}, {n}",
                    "str q0, [{dst}]",
                    "stur q0, [{de}, #-16]",
                    dst = in(reg) dst,
                    n = in(reg) n,
                    b = in(reg) u32::from(byte),
                    de = out(reg) _,
                    out("v0") _,
                    options(nostack, preserves_flags),
                );
            } else {
                let w8 = u64::from(byte).wrapping_mul(0x0101_0101_0101_0101);
                if n >= 8 {
                    core::arch::asm!(
                        "add {de}, {dst}, {n}",
                        "str {w}, [{dst}]",
                        "stur {w}, [{de}, #-8]",
                        dst = in(reg) dst,
                        n = in(reg) n,
                        de = out(reg) _,
                        w = in(reg) w8,
                        options(nostack, preserves_flags),
                    );
                } else if n >= 4 {
                    core::arch::asm!(
                        "add {de}, {dst}, {n}",
                        "str {w:w}, [{dst}]",
                        "stur {w:w}, [{de}, #-4]",
                        dst = in(reg) dst,
                        n = in(reg) n,
                        de = out(reg) _,
                        w = in(reg) w8,
                        options(nostack, preserves_flags),
                    );
                } else {
                    let mid = n >> 1;
                    core::arch::asm!(
                        "add {de}, {dst}, {n}",
                        "strb {w:w}, [{dst}]",
                        "strb {w:w}, [{dst}, {mid}]",
                        "sturb {w:w}, [{de}, #-1]",
                        dst = in(reg) dst,
                        mid = in(reg) mid,
                        n = in(reg) n,
                        de = out(reg) _,
                        w = in(reg) w8,
                        options(nostack, preserves_flags),
                    );
                }
            }
            return;
        }

        if n <= 128 {
            if n == 64 {
                core::arch::asm!(
                    "dup v0.16b, {b:w}",
                    "stp q0, q0, [{dst}]",
                    "stp q0, q0, [{dst}, #32]",
                    dst = in(reg) dst,
                    b = in(reg) u32::from(byte),
                    out("v0") _,
                    options(nostack, preserves_flags),
                );
            } else {
                core::arch::asm!(
                    "dup v0.16b, {b:w}",
                    "add {de}, {dst}, {n}",
                    "stp q0, q0, [{dst}]",
                    "stp q0, q0, [{dst}, #32]",
                    "stp q0, q0, [{de}, #-64]",
                    "stp q0, q0, [{de}, #-32]",
                    dst = in(reg) dst,
                    n = in(reg) n,
                    b = in(reg) u32::from(byte),
                    de = out(reg) _,
                    out("v0") _,
                    options(nostack, preserves_flags),
                );
            }
            return;
        }

        if n <= 256 {
            core::arch::asm!(
                "dup v0.16b, {b:w}",
                "add {de}, {dst}, {n}",
                "stp q0, q0, [{dst}]",
                "stp q0, q0, [{dst}, #32]",
                "stp q0, q0, [{dst}, #64]",
                "stp q0, q0, [{dst}, #96]",
                "stp q0, q0, [{de}, #-128]",
                "stp q0, q0, [{de}, #-96]",
                "stp q0, q0, [{de}, #-64]",
                "stp q0, q0, [{de}, #-32]",
                dst = in(reg) dst,
                n = in(reg) n,
                b = in(reg) u32::from(byte),
                de = out(reg) _,
                out("v0") _,
                options(nostack, preserves_flags),
            );
            return;
        }

        if n >= 131_072 {
            // `>= 128 KiB`: align to 128 B and stream with `stnp` to skip RFO reads.
            core::arch::asm!(
                "dup v0.16b, {b:w}",
                "add {de}, {d}, {n}",
                "and {tmp}, {d}, #127",
                "cbz {tmp}, 0f",
                "stp q0, q0, [{d}]",
                "stp q0, q0, [{d}, #32]",
                "stp q0, q0, [{d}, #64]",
                "stp q0, q0, [{d}, #96]",
                "mov {limit}, #128",
                "sub {tmp}, {limit}, {tmp}",
                "add {d}, {d}, {tmp}",
                "0:",
                "sub {limit}, {de}, #128",
                ".p2align 4",
                "2:",
                "stnp q0, q0, [{d}]",
                "stnp q0, q0, [{d}, #32]",
                "stnp q0, q0, [{d}, #64]",
                "stnp q0, q0, [{d}, #96]",
                "add {d}, {d}, #128",
                "cmp {d}, {limit}",
                "b.ls 2b",
                "cmp {d}, {de}",
                "b.eq 4f",
                "stp q0, q0, [{de}, #-128]",
                "stp q0, q0, [{de}, #-96]",
                "stp q0, q0, [{de}, #-64]",
                "stp q0, q0, [{de}, #-32]",
                "4:",
                d = inout(reg) dst => _,
                n = in(reg) n,
                b = in(reg) u32::from(byte),
                de = out(reg) _,
                limit = out(reg) _,
                tmp = out(reg) _,
                out("v0") _,
                options(nostack),
            );
            return;
        }

        // `257 <= n < 128 KiB`: align to 64 B only when unaligned and store 128 B/iter.
        core::arch::asm!(
            "dup v0.16b, {b:w}",
            "add {de}, {d}, {n}",
            "and {tmp}, {d}, #63",
            "cbz {tmp}, 0f",
            "stp q0, q0, [{d}]",
            "stp q0, q0, [{d}, #32]",
            "mov {limit}, #64",
            "sub {tmp}, {limit}, {tmp}",
            "add {d}, {d}, {tmp}",
            "0:",
            "sub {limit}, {de}, #128",
            ".p2align 4",
            "2:",
            "stp q0, q0, [{d}]",
            "stp q0, q0, [{d}, #32]",
            "stp q0, q0, [{d}, #64]",
            "stp q0, q0, [{d}, #96]",
            "add {d}, {d}, #128",
            "cmp {d}, {limit}",
            "b.ls 2b",
            "cmp {d}, {de}",
            "b.eq 4f",
            "stp q0, q0, [{de}, #-128]",
            "stp q0, q0, [{de}, #-96]",
            "stp q0, q0, [{de}, #-64]",
            "stp q0, q0, [{de}, #-32]",
            "4:",
            d = inout(reg) dst => _,
            n = in(reg) n,
            b = in(reg) u32::from(byte),
            de = out(reg) _,
            limit = out(reg) _,
            tmp = out(reg) _,
            out("v0") _,
            options(nostack),
        );
    }

    #[cfg(not(target_feature = "neon"))]
    // SAFETY: GPR fallback for `-neon` targets.
    unsafe {
        let w8 = u64::from(byte).wrapping_mul(0x0101_0101_0101_0101);
        if n < 16 {
            if n >= 8 {
                core::arch::asm!(
                    "add {de}, {dst}, {n}",
                    "str {w}, [{dst}]",
                    "stur {w}, [{de}, #-8]",
                    dst = in(reg) dst,
                    n = in(reg) n,
                    de = out(reg) _,
                    w = in(reg) w8,
                    options(nostack, preserves_flags),
                );
            } else if n >= 4 {
                core::arch::asm!(
                    "add {de}, {dst}, {n}",
                    "str {w:w}, [{dst}]",
                    "stur {w:w}, [{de}, #-4]",
                    dst = in(reg) dst,
                    n = in(reg) n,
                    de = out(reg) _,
                    w = in(reg) w8,
                    options(nostack, preserves_flags),
                );
            } else {
                let mid = n >> 1;
                core::arch::asm!(
                    "add {de}, {dst}, {n}",
                    "strb {w:w}, [{dst}]",
                    "strb {w:w}, [{dst}, {mid}]",
                    "sturb {w:w}, [{de}, #-1]",
                    dst = in(reg) dst,
                    mid = in(reg) mid,
                    n = in(reg) n,
                    de = out(reg) _,
                    w = in(reg) w8,
                    options(nostack, preserves_flags),
                );
            }
        } else {
            core::arch::asm!(
                "add {de}, {dst}, {rem}",
                "cmp {rem}, #64",
                "b.ls 3f",
                "2:",
                "stp {w}, {w}, [{d}]",
                "stp {w}, {w}, [{d}, #16]",
                "stp {w}, {w}, [{d}, #32]",
                "stp {w}, {w}, [{d}, #48]",
                "add {d}, {d}, #64",
                "sub {rem}, {rem}, #64",
                "cmp {rem}, #64",
                "b.hi 2b",
                "3:",
                "cmp {rem}, #16",
                "b.ls 5f",
                "4:",
                "stp {w}, {w}, [{d}], #16",
                "sub {rem}, {rem}, #16",
                "cmp {rem}, #16",
                "b.hi 4b",
                "5:",
                "stp {w}, {w}, [{de}, #-16]",
                dst = in(reg) dst,
                d = inout(reg) dst => _,
                rem = inout(reg) n => _,
                de = out(reg) _,
                w = in(reg) w8,
                options(nostack),
            );
        }
    }
}

/// Fills `n` bytes at `dst` with the low 8 bits of `c` and returns `dst`.
///
/// # Safety
///
/// If `n > 0`, `dst` must be valid for writes of `n` bytes.
#[inline]
#[doc(hidden)]
#[allow(unsafe_code)]
pub unsafe fn fill_bytes(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    if n == 0 {
        return dst;
    }

    let byte = u8::try_from(c & 0xff).unwrap_or(0);

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: `dst` is writable for `n` bytes.
        unsafe {
            fill_bytes_x86(dst, byte, n);
        }

        dst
    }

    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        // SAFETY: `dst` is writable for `n` bytes.
        unsafe {
            fill_bytes_aarch64(dst, byte, n);
        }

        dst
    }

    #[cfg(miri)]
    {
        // SAFETY: `dst` is writable for `n` bytes.
        unsafe {
            ptr::write_bytes(dst, byte, n);
        }

        dst
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", miri)))]
    {
        let mut i = 0usize;
        while i < n {
            // SAFETY: `i < n` within writable `dst`.
            let dp = unsafe { dst.add(i) };
            // SAFETY: `dp` is writable.
            unsafe {
                ptr::write(dp, byte);
            }

            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            // SAFETY: Prevents lowering to recursive `memset`.
            unsafe {
                core::arch::asm!("", options(nomem, nostack, preserves_flags));
            }

            i = i.wrapping_add(1);
        }

        dst
    }
}

#[cfg(any(
    miri,
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))
))]
#[inline]
const fn diff_u128(w1: u128, w2: u128) -> i32 {
    let diff = w1 ^ w2;
    #[cfg(target_endian = "little")]
    let shift = diff.trailing_zeros() & !7;
    #[cfg(target_endian = "big")]
    let shift = 120 - (diff.leading_zeros() & !7);

    let b1 = ((w1 >> shift) & 0xff) as u8;
    let b2 = ((w2 >> shift) & 0xff) as u8;
    (b1 as i32) - (b2 as i32)
}

#[inline]
const fn diff_u64(w1: u64, w2: u64) -> i32 {
    let diff = w1 ^ w2;
    #[cfg(target_endian = "little")]
    let shift = diff.trailing_zeros() & !7;
    #[cfg(target_endian = "big")]
    let shift = 56 - (diff.leading_zeros() & !7);

    let b1 = ((w1 >> shift) & 0xff) as u8;
    let b2 = ((w2 >> shift) & 0xff) as u8;
    (b1 as i32) - (b2 as i32)
}

#[inline]
const fn diff_u32(w1: u32, w2: u32) -> i32 {
    let diff = w1 ^ w2;
    #[cfg(target_endian = "little")]
    let shift = diff.trailing_zeros() & !7;
    #[cfg(target_endian = "big")]
    let shift = 24 - (diff.leading_zeros() & !7);

    let b1 = ((w1 >> shift) & 0xff) as u8;
    let b2 = ((w2 >> shift) & 0xff) as u8;
    (b1 as i32) - (b2 as i32)
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn compare_lt16(a: &[u8], b: &[u8]) -> i32 {
    if let (Some(&c1), Some(&c2)) = (a.first_chunk::<8>(), b.first_chunk::<8>()) {
        let a0 = u64::from_ne_bytes(c1);
        let b0 = u64::from_ne_bytes(c2);
        if a0 != b0 {
            return diff_u64(a0, b0);
        }

        if let (Some(&t1), Some(&t2)) = (a.last_chunk::<8>(), b.last_chunk::<8>()) {
            let a1 = u64::from_ne_bytes(t1);
            let b1 = u64::from_ne_bytes(t2);
            return if a1 == b1 { 0 } else { diff_u64(a1, b1) };
        }

        return 0;
    }

    if let (Some(&c1), Some(&c2)) = (a.first_chunk::<4>(), b.first_chunk::<4>()) {
        let a0 = u32::from_ne_bytes(c1);
        let b0 = u32::from_ne_bytes(c2);
        if a0 != b0 {
            return diff_u32(a0, b0);
        }

        if let (Some(&t1), Some(&t2)) = (a.last_chunk::<4>(), b.last_chunk::<4>()) {
            let a1 = u32::from_ne_bytes(t1);
            let b1 = u32::from_ne_bytes(t2);
            return if a1 == b1 { 0 } else { diff_u32(a1, b1) };
        }

        return 0;
    }

    match (a, b) {
        ([a0], [b0]) => i32::from(*a0) - i32::from(*b0),
        ([a0, a1], [b0, b1]) => {
            if a0 == b0 {
                i32::from(*a1) - i32::from(*b1)
            } else {
                i32::from(*a0) - i32::from(*b0)
            }
        }
        ([a0, a1, a2], [b0, b1, b2]) => {
            if a0 != b0 {
                i32::from(*a0) - i32::from(*b0)
            } else if a1 != b1 {
                i32::from(*a1) - i32::from(*b1)
            } else {
                i32::from(*a2) - i32::from(*b2)
            }
        }
        _ => 0,
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn compare_ge16_x86(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let ret: i32;

    // 64-byte unrolled SSE2 `pcmpeqb` + `pand` + `pmovmskb` loop (pure `x86-64-v1`, zero stack
    // spills, 1 branch per 64 bytes). Invariant: `p1 + rem == s1 + n`, `p2 + rem == s2 + n`,
    // and all bytes preceding `p1`/`p2` have already matched.
    // SAFETY: `n >= 16` initialized bytes at `s1` and `s2`.
    unsafe {
        core::arch::asm!(
            "cmp {rem}, 64",
            "jb 3f",
            "2:",
            "movdqu {a0}, xmmword ptr [{p1}]",
            "movdqu {a1}, xmmword ptr [{p1} + 16]",
            "movdqu {a2}, xmmword ptr [{p1} + 32]",
            "movdqu {a3}, xmmword ptr [{p1} + 48]",
            "movdqu {b0}, xmmword ptr [{p2}]",
            "movdqu {b1}, xmmword ptr [{p2} + 16]",
            "movdqu {b2}, xmmword ptr [{p2} + 32]",
            "movdqu {b3}, xmmword ptr [{p2} + 48]",
            "pcmpeqb {a0}, {b0}",
            "pcmpeqb {a1}, {b1}",
            "pcmpeqb {a2}, {b2}",
            "pcmpeqb {a3}, {b3}",
            "pand {a0}, {a1}",
            "pand {a2}, {a3}",
            "pand {a0}, {a2}",
            "pmovmskb {m:e}, {a0}",
            "cmp {m:e}, 0xffff",
            "jne 3f",
            "add {p1}, 64",
            "add {p2}, 64",
            "sub {rem}, 64",
            "cmp {rem}, 64",
            "jae 2b",
            "3:",
            "cmp {rem}, 16",
            "jb 4f",
            "movdqu {a0}, xmmword ptr [{p1}]",
            "movdqu {b0}, xmmword ptr [{p2}]",
            "pcmpeqb {a0}, {b0}",
            "pmovmskb {m:e}, {a0}",
            "xor {m:e}, 0xffff",
            "jnz 6f",
            "add {p1}, 16",
            "add {p2}, 16",
            "sub {rem}, 16",
            "jmp 3b",
            "4:",
            "test {rem}, {rem}",
            "jz 5f",
            "lea {p1}, [{p1} + {rem} - 16]",
            "lea {p2}, [{p2} + {rem} - 16]",
            "movdqu {a0}, xmmword ptr [{p1}]",
            "movdqu {b0}, xmmword ptr [{p2}]",
            "pcmpeqb {a0}, {b0}",
            "pmovmskb {m:e}, {a0}",
            "xor {m:e}, 0xffff",
            "jnz 6f",
            "5:",
            "xor {ret:e}, {ret:e}",
            "jmp 7f",
            "6:",
            "bsf {m:e}, {m:e}",
            "movzx {ret:e}, byte ptr [{p1} + {m}]",
            "movzx {rem:e}, byte ptr [{p2} + {m}]",
            "sub {ret:e}, {rem:e}",
            "7:",
            p1 = inout(reg) s1 => _,
            p2 = inout(reg) s2 => _,
            rem = inout(reg) n => _,
            m = out(reg) _,
            ret = out(reg) ret,
            a0 = out(xmm_reg) _,
            a1 = out(xmm_reg) _,
            a2 = out(xmm_reg) _,
            a3 = out(xmm_reg) _,
            b0 = out(xmm_reg) _,
            b1 = out(xmm_reg) _,
            b2 = out(xmm_reg) _,
            b3 = out(xmm_reg) _,
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn compare_ge16_aarch64(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let ret: i32;

    // 64-byte unrolled AdvSIMD `eor` + `orr` + `umaxp` loop, stepping 16 bytes with `cmtst` + `shrn`
    // nibble extraction to locate the exact first differing byte on mismatch.
    // SAFETY: `n >= 16` initialized bytes at `s1` and `s2`.
    unsafe {
        core::arch::asm!(
            "cmp {rem}, #64",
            "b.lo 3f",
            "2:",
            "ldp {a0:q}, {a1:q}, [{p1}]",
            "ldp {a2:q}, {a3:q}, [{p1}, #32]",
            "ldp {b0:q}, {b1:q}, [{p2}]",
            "ldp {b2:q}, {b3:q}, [{p2}, #32]",
            "eor {a0:v}.16b, {a0:v}.16b, {b0:v}.16b",
            "eor {a1:v}.16b, {a1:v}.16b, {b1:v}.16b",
            "eor {a2:v}.16b, {a2:v}.16b, {b2:v}.16b",
            "eor {a3:v}.16b, {a3:v}.16b, {b3:v}.16b",
            "orr {a0:v}.16b, {a0:v}.16b, {a1:v}.16b",
            "orr {a2:v}.16b, {a2:v}.16b, {a3:v}.16b",
            "orr {a0:v}.16b, {a0:v}.16b, {a2:v}.16b",
            "umaxp {a0:v}.16b, {a0:v}.16b, {a0:v}.16b",
            "fmov {m}, {a0:d}",
            "cbnz {m}, 3f",
            "add {p1}, {p1}, #64",
            "add {p2}, {p2}, #64",
            "sub {rem}, {rem}, #64",
            "cmp {rem}, #64",
            "b.hs 2b",
            "3:",
            "cmp {rem}, #16",
            "b.lo 4f",
            "ldr {a0:q}, [{p1}]",
            "ldr {b0:q}, [{p2}]",
            "eor {a0:v}.16b, {a0:v}.16b, {b0:v}.16b",
            "cmtst {a0:v}.16b, {a0:v}.16b, {a0:v}.16b",
            "shrn {a0:v}.8b, {a0:v}.8h, #4",
            "fmov {m}, {a0:d}",
            "cbnz {m}, 6f",
            "add {p1}, {p1}, #16",
            "add {p2}, {p2}, #16",
            "sub {rem}, {rem}, #16",
            "b 3b",
            "4:",
            "cbz {rem}, 5f",
            "add {p1}, {p1}, {rem}",
            "add {p2}, {p2}, {rem}",
            "sub {p1}, {p1}, #16",
            "sub {p2}, {p2}, #16",
            "ldr {a0:q}, [{p1}]",
            "ldr {b0:q}, [{p2}]",
            "eor {a0:v}.16b, {a0:v}.16b, {b0:v}.16b",
            "cmtst {a0:v}.16b, {a0:v}.16b, {a0:v}.16b",
            "shrn {a0:v}.8b, {a0:v}.8h, #4",
            "fmov {m}, {a0:d}",
            "cbnz {m}, 6f",
            "5:",
            "mov {ret:w}, wzr",
            "b 7f",
            "6:",
            "rbit {m}, {m}",
            "clz {m}, {m}",
            "lsr {m}, {m}, #2",
            "ldrb {ret:w}, [{p1}, {m}]",
            "ldrb {rem:w}, [{p2}, {m}]",
            "sub {ret:w}, {ret:w}, {rem:w}",
            "7:",
            p1 = inout(reg) s1 => _,
            p2 = inout(reg) s2 => _,
            rem = inout(reg) n => _,
            m = out(reg) _,
            ret = out(reg) ret,
            a0 = out(vreg) _,
            a1 = out(vreg) _,
            a2 = out(vreg) _,
            a3 = out(vreg) _,
            b0 = out(vreg) _,
            b1 = out(vreg) _,
            b2 = out(vreg) _,
            b3 = out(vreg) _,
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(any(
    miri,
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))
))]
#[inline]
fn compare_ge16_portable(s1: &[u8], s2: &[u8]) -> i32 {
    let (c1, _) = s1.as_chunks::<16>();
    let (c2, _) = s2.as_chunks::<16>();
    for (&chunk1, &chunk2) in c1.iter().zip(c2.iter()) {
        let a = u128::from_ne_bytes(chunk1);
        let b = u128::from_ne_bytes(chunk2);
        if a != b {
            return diff_u128(a, b);
        }

        #[cfg(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
        // SAFETY: Prevents lowering to recursive `memcmp`/`bcmp`.
        #[allow(unsafe_code)]
        unsafe {
            core::arch::asm!("", options(nomem, nostack, preserves_flags));
        }
    }

    if let (Some(&t1), Some(&t2)) = (s1.last_chunk::<16>(), s2.last_chunk::<16>()) {
        let aw = u128::from_ne_bytes(t1);
        let bw = u128::from_ne_bytes(t2);
        return if aw == bw { 0 } else { diff_u128(aw, bw) };
    }

    0
}

/// Lexicographically compares `n` unsigned bytes at `s1` and `s2` (`memcmp` semantics).
///
/// # Safety
///
/// If `n > 0`, `s1` and `s2` must each be valid for reads of `n` initialized bytes.
#[must_use]
#[inline]
#[allow(unsafe_code)]
unsafe fn compare_bytes(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    if n == 0 || ptr::eq(s1, s2) {
        return 0;
    }

    if n < 16 {
        // SAFETY: `1 <= n < 16` initialized bytes at `s1`.
        let a = unsafe { slice::from_raw_parts(s1, n) };
        // SAFETY: `1 <= n < 16` initialized bytes at `s2`.
        let b = unsafe { slice::from_raw_parts(s2, n) };
        return compare_lt16(a, b);
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    // SAFETY: `n >= 16` initialized bytes at `s1` and `s2`.
    unsafe {
        compare_ge16_x86(s1, s2, n)
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
    // SAFETY: `n >= 16` initialized bytes at `s1` and `s2`.
    unsafe {
        compare_ge16_aarch64(s1, s2, n)
    }

    #[cfg(any(
        miri,
        not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        ))
    ))]
    {
        // SAFETY: `n >= 16` initialized bytes at `s1`.
        let a = unsafe { slice::from_raw_parts(s1, n) };
        // SAFETY: `n >= 16` initialized bytes at `s2`.
        let b = unsafe { slice::from_raw_parts(s2, n) };
        compare_ge16_portable(a, b)
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn c_string_len_x86(s: *const u8) -> usize {
    let len: usize;

    // Page-safe SSE2 `strlen` (baseline `x86-64-v1`):
    // 1. Align down to 16 bytes (`p = s & !15`, in the same 4 KiB+ page as `s`) and mask `< s`.
    // 2. Step 16-byte aligned chunks until `p` reaches a 64-byte cache-line boundary (`p & 63 == 0`).
    // 3. Scan 64 bytes per iteration (`4 x movdqa` + `3 x pminub` + `pcmpeqb` + `pmovmskb`):
    //    because `p` is 64-byte aligned and hardware pages are `>= 4096` bytes (`64 * 64`),
    //    `[p .. p + 64]` never crosses a page boundary even 1 byte before a `PROT_NONE` guard page.
    // SAFETY: `s` is a valid NUL-terminated string; all loads stay within readable pages.
    unsafe {
        core::arch::asm!(
            "mov ecx, {s:e}",
            "and ecx, 15",
            "mov {p}, {s}",
            "and {p}, -16",
            "pxor {zero}, {zero}",
            "movdqa {v0}, xmmword ptr [{p}]",
            "pcmpeqb {v0}, {zero}",
            "pmovmskb {mask:e}, {v0}",
            "shr {mask:e}, cl",
            "test {mask:e}, {mask:e}",
            "jnz 5f",
            "add {p}, 16",
            "2:",
            "test {p:l}, 63",
            "jz 3f",
            "movdqa {v0}, xmmword ptr [{p}]",
            "pcmpeqb {v0}, {zero}",
            "pmovmskb {mask:e}, {v0}",
            "test {mask:e}, {mask:e}",
            "jnz 6f",
            "add {p}, 16",
            "jmp 2b",
            "3:",
            "movdqa {v0}, xmmword ptr [{p}]",
            "movdqa {v1}, xmmword ptr [{p} + 16]",
            "movdqa {v2}, xmmword ptr [{p} + 32]",
            "movdqa {v3}, xmmword ptr [{p} + 48]",
            "pminub {v0}, {v1}",
            "pminub {v2}, {v3}",
            "pminub {v0}, {v2}",
            "pcmpeqb {v0}, {zero}",
            "pmovmskb {mask:e}, {v0}",
            "test {mask:e}, {mask:e}",
            "jnz 4f",
            "add {p}, 64",
            "jmp 3b",
            "4:",
            "movdqa {v0}, xmmword ptr [{p}]",
            "pcmpeqb {v0}, {zero}",
            "pmovmskb {mask:e}, {v0}",
            "test {mask:e}, {mask:e}",
            "jnz 6f",
            "add {p}, 16",
            "pcmpeqb {v1}, {zero}",
            "pmovmskb {mask:e}, {v1}",
            "test {mask:e}, {mask:e}",
            "jnz 6f",
            "add {p}, 16",
            "movdqa {v0}, xmmword ptr [{p}]",
            "pcmpeqb {v0}, {zero}",
            "pmovmskb {mask:e}, {v0}",
            "test {mask:e}, {mask:e}",
            "jnz 6f",
            "add {p}, 16",
            "pcmpeqb {v3}, {zero}",
            "pmovmskb {mask:e}, {v3}",
            "jmp 6f",
            "5:",
            "bsf {len:e}, {mask:e}",
            "jmp 7f",
            "6:",
            "bsf {mask:e}, {mask:e}",
            "add {p}, {mask}",
            "sub {p}, {s}",
            "mov {len}, {p}",
            "7:",
            s = in(reg) s,
            p = out(reg) _,
            mask = out(reg) _,
            len = out(reg) len,
            out("rcx") _,
            zero = out(xmm_reg) _,
            v0 = out(xmm_reg) _,
            v1 = out(xmm_reg) _,
            v2 = out(xmm_reg) _,
            v3 = out(xmm_reg) _,
            options(nostack, readonly),
        );
    }

    len
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
#[inline]
#[allow(unsafe_code)]
unsafe fn c_string_len_aarch64(s: *const u8) -> usize {
    let len: usize;

    // Page-safe & Armv8.5-MTE-safe 16-byte aligned AdvSIMD `strlen`:
    // Steps strictly one 16-byte aligned granule at a time (`shrn` 4-bit-per-byte nibble mask),
    // never crossing either a 4 KiB+ MMU page or a 16-byte MTE tag granule.
    // SAFETY: `s` is a valid NUL-terminated string; `[s & !15 .. +16]` shares `s`'s page & MTE tag.
    unsafe {
        core::arch::asm!(
            "and {p}, {s}, #-16",
            "and {sh}, {s}, #15",
            "lsl {sh}, {sh}, #2",
            "ldr {v0:q}, [{p}]",
            "cmeq {v0:v}.16b, {v0:v}.16b, #0",
            "shrn {v0:v}.8b, {v0:v}.8h, #4",
            "fmov {m}, {v0:d}",
            "lsr {m}, {m}, {sh}",
            "cbnz {m}, 3f",
            "2:",
            "ldr {v0:q}, [{p}, #16]!",
            "cmeq {v0:v}.16b, {v0:v}.16b, #0",
            "shrn {v0:v}.8b, {v0:v}.8h, #4",
            "fmov {m}, {v0:d}",
            "cbz {m}, 2b",
            "rbit {m}, {m}",
            "clz {m}, {m}",
            "add {p}, {p}, {m}, lsr #2",
            "sub {len}, {p}, {s}",
            "b 4f",
            "3:",
            "rbit {m}, {m}",
            "clz {m}, {m}",
            "lsr {len}, {m}, #2",
            "4:",
            s = in(reg) s,
            p = out(reg) _,
            sh = out(reg) _,
            m = out(reg) _,
            len = out(reg) len,
            v0 = out(vreg) _,
            options(nostack, readonly),
        );
    }

    len
}

/// Computes the length of a NUL-terminated byte string (`strlen` semantics).
///
/// # Safety
///
/// `s` must be non-null and point to a NUL-terminated sequence of initialized bytes.
#[must_use]
#[inline]
/// Returns the byte length of the NUL-terminated string starting at `s`.
///
/// # Safety
///
/// `s` must point to a valid NUL-terminated byte sequence within a single allocated object.
#[doc(hidden)]
#[allow(unsafe_code, clippy::missing_const_for_fn)]
pub unsafe fn c_string_len(s: *const u8) -> usize {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    // SAFETY: Caller upholds valid NUL-terminated string `s`.
    unsafe {
        c_string_len_x86(s)
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
    // SAFETY: Caller upholds valid NUL-terminated string `s`.
    unsafe {
        c_string_len_aarch64(s)
    }

    #[cfg(not(any(
        all(target_arch = "x86_64", not(miri)),
        all(target_arch = "aarch64", target_feature = "neon", not(miri)),
    )))]
    {
        let mut len = 0usize;

        loop {
            // SAFETY: Caller guarantees a NUL terminator exists within the allocation.
            let ptr = unsafe { s.add(len) };
            // SAFETY: `ptr` points to an initialized byte up to and including NUL.
            let b = unsafe { *ptr };

            if b == 0 {
                return len;
            }

            #[cfg(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
            // SAFETY: Loop-idiom barrier prevents lowering into recursive `strlen`.
            unsafe {
                core::arch::asm!("", options(nomem, nostack, preserves_flags));
            }

            len = len.wrapping_add(1);
        }
    }
}

#[cfg(all(target_os = "linux", not(miri), not(feature = "hosted")))]
static AUXV_HWCAP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(all(target_os = "linux", not(miri), not(feature = "hosted")))]
static AUXV_HWCAP2: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(all(target_os = "linux", not(test), not(miri), not(feature = "hosted")))]
pub(crate) fn init_auxv_hwcaps(hwcap: usize, hwcap2: usize) {
    AUXV_HWCAP.store(hwcap, core::sync::atomic::Ordering::Relaxed);
    AUXV_HWCAP2.store(hwcap2, core::sync::atomic::Ordering::Relaxed);
}

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
pub use symbols::__carbyne_mem_anchor;

#[cfg(any(test, miri, feature = "hosted"))]
#[doc(hidden)]
#[allow(clippy::missing_const_for_fn)]
pub extern "C" fn __carbyne_mem_anchor() {}

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
mod symbols {
    use core::ffi::{c_char, c_int, c_void};

    /// Anchor referenced by `carbyne::entry!` so single-pass linkers always extract this CGU.
    #[doc(hidden)]
    #[allow(clippy::missing_const_for_fn)]
    pub extern "C" fn __carbyne_mem_anchor() {}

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

    /// Freestanding `getauxval` queried by `libcompiler_builtins` on `AArch64` (`init_have_lse_atomics`
    /// and `__init_cpu_features`) when linking outline atomics without `libc`.
    #[cfg(target_os = "linux")]
    #[unsafe(no_mangle)]
    extern "C" fn getauxval(kind: usize) -> usize {
        match kind {
            16 => super::AUXV_HWCAP.load(core::sync::atomic::Ordering::Relaxed),
            26 => super::AUXV_HWCAP2.load(core::sync::atomic::Ordering::Relaxed),
            _ => 0,
        }
    }
}
