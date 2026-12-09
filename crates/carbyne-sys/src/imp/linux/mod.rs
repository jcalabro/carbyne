#![allow(clippy::redundant_pub_crate)]

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod adapter;
pub mod clone;
pub mod futex;
pub mod topology;
mod vdso;
#[cfg(target_arch = "x86_64")]
mod x86_64;

pub(crate) use adapter::*;

#[cfg(all(target_arch = "aarch64", not(miri)))]
use aarch64 as arch;
#[cfg(all(target_arch = "x86_64", not(miri)))]
use x86_64 as arch;

#[cfg(not(miri))]
use arch::Arg;
use core::ffi::CStr;
use core::ptr::NonNull;

use crate::process::CStrPtr;

use crate::sys::{Errno, Fd, PageFaults};

#[cfg(not(miri))]
pub const PROT_NONE: usize = 0x0;

#[cfg(not(miri))]
pub const PROT_READ: usize = 0x1;

#[cfg(not(miri))]
pub const PROT_WRITE: usize = 0x2;

#[cfg(not(miri))]
const MAP_SHARED: usize = 0x01;

#[cfg(not(miri))]
const MAP_PRIVATE: usize = 0x02;

#[cfg(not(miri))]
const MAP_ANONYMOUS: usize = 0x20;

#[cfg(not(miri))]
const MAP_POPULATE: usize = 0x0000_8000;

#[cfg(not(miri))]
pub const MAP_HUGETLB: usize = 0x0004_0000;

#[cfg(not(miri))]
pub const MAP_HUGE_2MB: usize = 21 << 26;

#[cfg(not(miri))]
pub const MAP_HUGE_1GB: usize = 30 << 26;

#[cfg(not(miri))]
pub const MADV_HUGEPAGE: usize = 14;

#[cfg(not(miri))]
pub const MADV_DONTDUMP: usize = 16;

#[cfg(not(miri))]
pub const MADV_POPULATE_WRITE: usize = 23;

#[cfg(not(miri))]
const O_RDWR: u64 = 0o2;

#[cfg(not(miri))]
const O_NONBLOCK: usize = 0o4000;

#[cfg(not(miri))]
const O_CLOEXEC: usize = 0o2_000_000;

#[cfg(not(miri))]
const AT_FDCWD_RAW: i32 = -100;

#[cfg(not(miri))]
const MLOCK_ONFAULT: usize = 0x01;

#[cfg(not(miri))]
const CLOCK_REALTIME: usize = 0;

#[cfg(not(miri))]
const CLOCK_MONOTONIC: usize = 1;

#[cfg(not(miri))]
const CLOCK_BOOTTIME: usize = 7;

static CACHED_PAGE_SIZE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(not(miri))]
const RUSAGE_SELF: usize = 0;

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
pub use arch::_start as __carbyne_start;

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn __carbyne_main(args: crate::ProcessArgs) -> i32;
}

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
extern "C" fn entry_trampoline(initial_sp: *const usize) -> ! {
    use core::sync::atomic::Ordering;

    // SAFETY: `initial_sp` is the unmodified stack pointer handed to `_start` by
    // the kernel ELF loader and remains valid for the entire lifetime of the process.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(initial_sp) };
    CACHED_PAGE_SIZE.store(args.page_size(), Ordering::Relaxed);

    let first_entry = !IMAGE_READY.load(Ordering::Relaxed);
    if first_entry {
        protect_relro(args.page_size());
        IMAGE_READY.store(true, Ordering::Relaxed);
    }

    let start = args.start_info();
    let hwcap = start.aux_value(crate::args::AuxKey::HWCAP).unwrap_or(0);
    let hwcap2 = start.aux_value(crate::args::AuxKey::HWCAP2).unwrap_or(0);
    crate::mem::init_auxv_hwcaps(hwcap, hwcap2);
    crate::cpu::init_from_auxv(hwcap, hwcap2);
    crate::os::embed::mark_attached_from_entry();

    if first_entry {
        run_init_array(initial_sp, args.argc());
    }

    // SAFETY: `__carbyne_main` is defined by `carbyne::entry!` with `extern "Rust"` ABI.
    let code = unsafe { __carbyne_main(args) };

    exit_group(code)
}

/// Set once this image is relocated and its `PT_GNU_RELRO` segment is read-only. `_start`
/// reads it, so code that jumps back into `_start` repeats neither step, nor the constructors.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
static IMAGE_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Calls the image's `.init_array` constructors in order with `(argc, argv, envp)`, as a C
/// runtime would. On aarch64, `compiler_builtins` registers two that detect LSE atomics and
/// CPU features through `getauxval`, so this runs after the hwcaps are stored.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
// `argc`, `argv`, and `envp` are the C runtime's names for these.
#[allow(unsafe_code, clippy::similar_names)]
fn run_init_array(initial_sp: *const usize, arg_count: usize) {
    type Constructor = unsafe extern "C" fn(i32, *const *const u8, *const *const u8);

    unsafe extern "C" {
        // Linker-defined bounds of `.init_array`. With no constructors they are equal, and
        // some linkers (mold) then define both as absolute 0.
        static __init_array_start: [Constructor; 0];
        static __init_array_end: [Constructor; 0];
    }

    let start = (&raw const __init_array_start).cast::<Constructor>();
    let end = (&raw const __init_array_end).cast::<Constructor>();
    let Some(bytes) = end.addr().checked_sub(start.addr()) else {
        arch::trap()
    };
    if bytes == 0 {
        return;
    }
    if !bytes.is_multiple_of(size_of::<Constructor>()) || !start.is_aligned() {
        arch::trap();
    }
    let len = bytes / size_of::<Constructor>();
    let (Ok(argc), Some(envp_slot)) = (i32::try_from(arg_count), arg_count.checked_add(2)) else {
        arch::trap()
    };

    // The kernel lays out `argc`, then `argv[argc]` and its null, then `envp`.
    let argv = initial_sp.wrapping_add(1).cast::<*const u8>();
    let envp = initial_sp.wrapping_add(envp_slot).cast::<*const u8>();

    // SAFETY: The linker places `len` relocated constructor pointers between the two bounds,
    // inside this image's read-only `PT_GNU_RELRO` segment.
    let constructors = unsafe { core::slice::from_raw_parts(start, len) };
    for constructor in constructors {
        // SAFETY: Each entry is a constructor that the linked objects registered to run once
        // before `main`, with the C runtime's `(argc, argv, envp)` arguments.
        unsafe { constructor(argc, argv, envp) };
    }
}

/// Makes the image's `PT_GNU_RELRO` segment (vtables, function-pointer tables, `.got`)
/// read-only now that `_start` has relocated it, the step a dynamic loader would take.
/// Traps rather than run with that segment writable.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
fn protect_relro(page_size: usize) {
    const PT_LOAD: u32 = 1;
    const PT_GNU_RELRO: u32 = 0x6474_e552;

    #[repr(C)]
    #[allow(clippy::struct_field_names, dead_code)]
    struct Elf64Ehdr {
        e_ident: [u8; 16],
        e_type: u16,
        e_machine: u16,
        e_version: u32,
        e_entry: usize,
        e_phoff: usize,
        e_shoff: usize,
        e_flags: u32,
        e_ehsize: u16,
        e_phentsize: u16,
        e_phnum: u16,
        e_shentsize: u16,
        e_shnum: u16,
        e_shstrndx: u16,
    }

    #[repr(C)]
    #[allow(clippy::struct_field_names, dead_code)]
    struct Elf64Phdr {
        p_type: u32,
        p_flags: u32,
        p_offset: usize,
        p_vaddr: usize,
        p_paddr: usize,
        p_filesz: usize,
        p_memsz: usize,
        p_align: usize,
    }

    unsafe extern "C" {
        // The linker places the ELF header at the first byte of the image.
        static __ehdr_start: Elf64Ehdr;
    }

    let ehdr = &raw const __ehdr_start;
    // SAFETY: The kernel mapped the ELF header with the image, and nothing writes to it.
    let header = unsafe { ehdr.read() };

    let phdrs = ehdr.wrapping_byte_add(header.e_phoff).cast::<Elf64Phdr>();
    if !phdrs.is_aligned() {
        arch::trap();
    }

    // SAFETY: `__carbyne_relocate` checked that the `e_phnum` program headers at `e_phoff`
    // lie inside the image, which stays mapped for the whole process. Nothing writes to them.
    let table = unsafe { core::slice::from_raw_parts(phdrs, usize::from(header.e_phnum)) };

    let mut image_vaddr = None;
    let mut relro = None;
    for ph in table {
        match ph.p_type {
            PT_LOAD if ph.p_offset == 0 => image_vaddr = Some(ph.p_vaddr),
            PT_GNU_RELRO => relro = Some((ph.p_vaddr, ph.p_memsz)),
            _ => {}
        }
    }

    let Some((relro_vaddr, relro_len)) = relro else {
        return;
    };
    let Some(image_vaddr) = image_vaddr else {
        arch::trap()
    };

    // The load bias is 0 for non-PIE images and the random load address for static-pie ones.
    // Like glibc, round both ends down so a page shared with `.data` stays writable.
    let bias = ehdr.addr().wrapping_sub(image_vaddr);
    let start = bias.wrapping_add(relro_vaddr) & !(page_size - 1);
    let end = bias.wrapping_add(relro_vaddr).wrapping_add(relro_len) & !(page_size - 1);
    if end <= start {
        return;
    }

    let Some(ptr) = NonNull::new(ehdr.cast::<u8>().cast_mut().with_addr(start)) else {
        arch::trap()
    };
    // SAFETY: `[start, end)` is page-aligned and lies inside this image's own `PT_GNU_RELRO`
    // segment, which nothing writes to after relocation.
    if unsafe { mprotect_region(ptr, end - start, PROT_READ) }.is_err() {
        arch::trap();
    }
}

/// Miri entrypoint helper invoked by `carbyne::entry!`'s `miri_start`.
/// Synthesizes a valid Linux ELF startup stack frame from Miri's `(argc, argv)` so
/// `ProcessArgs::from_raw_stack` is exercised under Miri with strict provenance.
///
/// # Safety
///
/// Must be called at most once on the initial thread with Miri's valid `(argc, argv)`
/// startup arguments (where `argv` is null or points to `argc` valid NUL-terminated
/// string pointers valid for `'static`).
#[cfg(all(not(test), miri))]
#[allow(unsafe_code)]
pub unsafe fn __carbyne_miri_start(
    argc: isize,
    argv: *const *const u8,
    main_fn: fn(crate::ProcessArgs) -> i32,
) -> isize {
    use core::sync::atomic::{AtomicBool, Ordering};

    const MAX_MIRI_ARGS: usize = 32;
    const RANDOM_BYTES: [u8; 16] = *b"carbyne-miriseed";
    const EXEC_NAME: &[u8] = b"/miri/carbyne_bin\0";
    const ENV0: &[u8] = b"CARBYNE_ENV=miri\0";
    const ENV1: &[u8] = b"TERM=dumb\0";

    #[repr(C, align(16))]
    struct MiriFrame {
        slots: [*const u8; 2 + MAX_MIRI_ARGS + 3 + 8],
    }

    struct SyncFrame(core::cell::UnsafeCell<MiriFrame>);

    // SAFETY: Guarded by `STARTED` so `STARTUP_FRAME` is written at most once before any shared borrow.
    unsafe impl Sync for SyncFrame {}

    static STARTED: AtomicBool = AtomicBool::new(false);
    static STARTUP_FRAME: SyncFrame = SyncFrame(core::cell::UnsafeCell::new(MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    }));

    if STARTED.swap(true, Ordering::SeqCst) {
        return 101;
    }

    let count = usize::try_from(argc).unwrap_or(0).min(MAX_MIRI_ARGS);
    let mut frame = MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    };

    let mut idx = 0usize;
    while idx < count && !argv.is_null() {
        // SAFETY: Miri passes `argv` with `argc` valid pointer slots.
        let slot = unsafe { argv.add(idx) };
        // SAFETY: `slot` is readable within `argv`.
        let arg_ptr = unsafe { *slot };

        frame.slots[1 + idx] = arg_ptr;
        idx += 1;
    }

    let actual_argc = idx;
    frame.slots[0] = core::ptr::without_provenance(actual_argc);
    frame.slots[1 + actual_argc] = core::ptr::null();

    let env_base = 2 + actual_argc;
    frame.slots[env_base] = ENV0.as_ptr();
    frame.slots[env_base + 1] = ENV1.as_ptr();
    frame.slots[env_base + 2] = core::ptr::null();

    let aux_base = env_base + 3;
    frame.slots[aux_base] = core::ptr::without_provenance(crate::args::AuxKey::PAGESZ.as_raw());
    frame.slots[aux_base + 1] = core::ptr::without_provenance(4096);
    frame.slots[aux_base + 2] = core::ptr::without_provenance(crate::args::AuxKey::RANDOM.as_raw());
    frame.slots[aux_base + 3] = RANDOM_BYTES.as_ptr();
    frame.slots[aux_base + 4] = core::ptr::without_provenance(crate::args::AuxKey::EXECFN.as_raw());
    frame.slots[aux_base + 5] = EXEC_NAME.as_ptr();
    frame.slots[aux_base + 6] = core::ptr::without_provenance(crate::args::AuxKey::NULL.as_raw());
    frame.slots[aux_base + 7] = core::ptr::null();

    let dst = STARTUP_FRAME.0.get();

    // SAFETY: `STARTED` guarantees this write runs once prior to creating any `&'static` references.
    unsafe {
        core::ptr::write(dst, frame);
    }

    let sp = dst.cast::<usize>().cast_const();

    // SAFETY: `sp` points to `STARTUP_FRAME`, valid and immutable for `'static`.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(sp) };
    CACHED_PAGE_SIZE.store(args.page_size(), Ordering::Relaxed);
    let start = args.start_info();
    crate::cpu::init_from_auxv(
        start.aux_value(crate::args::AuxKey::HWCAP).unwrap_or(0),
        start.aux_value(crate::args::AuxKey::HWCAP2).unwrap_or(0),
    );

    main_fn(args) as isize
}

#[cfg(not(miri))]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn decode(ret: isize) -> Result<usize, Errno> {
    // Linux encodes syscall errors in `-4095..=-1` (`-MAX_ERRNO..=-1`); all other
    // values (including high 57-bit LA57 addresses) are successful return values.
    let raw = ret.cast_unsigned();
    if raw >= (-4095isize).cast_unsigned() {
        return Err(Errno::from_raw(ret.wrapping_neg().cast_unsigned() as u16));
    }

    Ok(raw)
}

#[allow(unsafe_code)]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, Errno> {
    #[cfg(not(miri))]
    {
        // Zero-extend 32-bit `unsigned int fd` to match Linux syscall ABI and strict seccomp filters.
        let raw_fd = fd.as_raw().cast_unsigned() as usize;

        // SAFETY: `buf` is valid for reads of `buf.len()` bytes with intact provenance.
        let ret = unsafe {
            arch::syscall3_ro(
                arch::SYS_WRITE,
                Arg::int(raw_fd),
                Arg::ptr(buf.as_ptr()),
                Arg::int(buf.len()),
            )
        };

        decode(ret)
    }

    #[cfg(miri)]
    {
        unsafe extern "C" {
            #[link_name = "write"]
            fn miri_libc_write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
        }

        let raw_fd = fd.as_raw();
        if raw_fd < 0 {
            return Err(Errno::EBADF);
        }

        // SAFETY: Miri's built-in `write` shim validates initialized bytes in `buf` and handles
        // stdout/stderr even with Miri isolation enabled.
        let ret = unsafe { miri_libc_write(raw_fd, buf.as_ptr().cast(), buf.len()) };
        if ret < 0 {
            return Err(Errno::EPERM);
        }

        Ok(ret.cast_unsigned())
    }
}

/// Writes the entirety of `buf` to `fd`, retrying on `Errno::EINTR` and advancing across partial writes.
pub fn write_all(fd: Fd, mut buf: &[u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        match write(fd, buf) {
            Ok(0) => return Err(Errno::EPIPE),
            Ok(n) => {
                buf = buf.get(n..).ok_or(Errno::EINVAL)?;
            }
            Err(Errno::EINTR) => {}
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

#[allow(unsafe_code)]
pub fn exit_group(code: i32) -> ! {
    #[cfg(not(miri))]
    {
        let raw_code = code.cast_unsigned() as usize;

        // Terminate all threads in the process (`exit_group(2)`).
        // SAFETY: `SYS_EXIT_GROUP` takes a single exit status integer.
        let _ = unsafe { arch::syscall1(arch::SYS_EXIT_GROUP, Arg::int(raw_code)) };

        // Fall back to single-thread `exit(2)` if a seccomp filter or minimal kernel
        // rejected `exit_group` with `ENOSYS`/`EPERM`.
        exit(code)
    }

    #[cfg(miri)]
    {
        exit(code)
    }
}

#[allow(unsafe_code)]
pub fn exit(code: i32) -> ! {
    #[cfg(not(miri))]
    {
        let raw_code = code.cast_unsigned() as usize;

        // SAFETY: `SYS_EXIT` takes a single exit status integer.
        let _ = unsafe { arch::syscall1(arch::SYS_EXIT, Arg::int(raw_code)) };

        // If a hostile seccomp policy prevented even `SYS_EXIT` from terminating the
        // task, trap deterministically (`SIGILL`) rather than invoking `noreturn` UB.
        arch::trap()
    }

    #[cfg(miri)]
    {
        unsafe extern "C" {
            #[link_name = "exit"]
            fn miri_libc_exit(status: i32) -> !;
        }

        // SAFETY: Invokes Miri's process-exit shim directly.
        unsafe { miri_libc_exit(code) }
    }
}

/// Maps `len` bytes of private anonymous virtual memory with `prot` and `extra_flags`.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn mmap_anonymous(len: usize, prot: usize, extra_flags: usize) -> Result<NonNull<u8>, Errno> {
    const ALLOWED_EXTRA: usize = MAP_HUGETLB | MAP_HUGE_2MB | MAP_HUGE_1GB;

    if (extra_flags & !ALLOWED_EXTRA) != 0 {
        return Err(Errno::EINVAL);
    }

    let flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;

    // SAFETY: Anonymous `mmap` with `addr = NULL`, `fd = -1`, `offset = 0`, and no `MAP_FIXED`
    // creates a fresh disjoint mapping without mutating existing Rust allocations.
    let raw = unsafe { arch::syscall_mmap(core::ptr::null_mut(), len, prot, flags, -1, 0) };
    let signed_addr = raw.addr().cast_signed();

    if (-4095..0).contains(&signed_addr) {
        let code = u16::try_from(signed_addr.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    NonNull::new(raw).ok_or(Errno::ENOMEM)
}

/// Verifies `page_size` is at least the running kernel's `PAGE_SIZE`.
///
/// Prevents sub-page `mprotect` calls on variable-page-size `AArch64` kernels from rounding up
/// and silently overwriting trailing `PROT_NONE` guard pages.
#[cfg(all(not(miri), not(target_arch = "x86_64")))]
#[allow(unsafe_code)]
pub fn ensure_os_page_aligned(page_size: usize) -> Result<(), Errno> {
    let probe_addr = core::ptr::without_provenance_mut::<u8>(page_size);

    // SAFETY: `mprotect(addr, 0, PROT_NONE)` with `len == 0` performs a pure kernel `PAGE_MASK`
    // alignment check in `do_mprotect_pkey` without modifying any VMA or memory permissions.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_MPROTECT,
            Arg::mut_ptr(probe_addr),
            Arg::int(0),
            Arg::int(PROT_NONE),
        )
    };

    match decode(ret) {
        Ok(_) | Err(Errno::ENOSYS | Errno::EPERM | Errno::EACCES) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Updates memory protection flags on `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be page-aligned and belong to a mapping owned by the caller.
#[cfg(not(miri))]
#[allow(unsafe_code)]
/// Changes memory protection flags on `[ptr, ptr + len)` via `SYS_MPROTECT`.
///
/// # Safety
///
/// `ptr` and `len` must specify a valid page-aligned mapped memory range.
pub unsafe fn mprotect_region(ptr: NonNull<u8>, len: usize, prot: usize) -> Result<(), Errno> {
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is a valid owned page-aligned mapping span.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_MPROTECT,
            Arg::mut_ptr(ptr.as_ptr()),
            Arg::int(len),
            Arg::int(prot),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Applies `madvise(2)` advice to `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a mapping owned by the caller, and `advice` must not
/// discard initialized live Rust data (`MADV_DONTNEED`/`MADV_FREE`) while borrowed.
#[cfg(not(miri))]
#[allow(unsafe_code)]
/// Applies `madvise` advice to `[ptr, ptr + len)` via `SYS_MADVISE`.
///
/// # Safety
///
/// `ptr` and `len` must specify a valid mapped memory range.
pub unsafe fn madvise_region(ptr: NonNull<u8>, len: usize, advice: usize) -> Result<(), Errno> {
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is owned and `advice` preserves memory safety.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_MADVISE,
            Arg::mut_ptr(ptr.as_ptr()),
            Arg::int(len),
            Arg::int(advice),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Locks `[ptr..ptr + len]` into physical RAM (`mlock2` with fallback to `mlock`).
/// When `on_fault` is `true`, uses `MLOCK_ONFAULT` so pages lock lazily as they fault.
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a valid mapping owned by the caller.
#[cfg(not(miri))]
#[allow(unsafe_code)]
/// Locks `[ptr, ptr + len)` into RAM via `SYS_MLOCK2` / `SYS_MLOCK`.
///
/// # Safety
///
/// `ptr` and `len` must specify a valid mapped memory range.
pub unsafe fn mlock_region(ptr: NonNull<u8>, len: usize, on_fault: bool) -> Result<(), Errno> {
    let flags = if on_fault { MLOCK_ONFAULT } else { 0 };

    // SAFETY: `mlock2(addr, len, flags)` pins pages without altering memory contents.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_MLOCK2,
            Arg::mut_ptr(ptr.as_ptr()),
            Arg::int(len),
            Arg::int(flags),
        )
    };

    match decode(ret) {
        Ok(_) => Ok(()),
        Err(Errno::ENOSYS | Errno::EINVAL | Errno::EPERM | Errno::EOPNOTSUPP) => {
            // SAFETY: Fallback `mlock(addr, len)` for pre-4.4 kernels or container seccomp filters.
            let legacy = unsafe {
                arch::syscall2(arch::SYS_MLOCK, Arg::mut_ptr(ptr.as_ptr()), Arg::int(len))
            };

            let _ = decode(legacy)?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Unmaps `[ptr..ptr + len]` via `munmap(2)`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be a page-aligned mapping exclusively owned by the caller, and no
/// references into the unmapped range may be used after this call.
#[cfg(not(miri))]
#[allow(unsafe_code)]
/// Unmaps `[ptr, ptr + len)` via `SYS_MUNMAP`.
///
/// # Safety
///
/// `ptr` and `len` must specify a valid mapped region that is no longer referenced anywhere.
pub unsafe fn munmap_region(ptr: NonNull<u8>, len: usize) -> Result<(), Errno> {
    // SAFETY: Caller guarantees exclusive ownership and no live borrows into `[ptr..ptr + len]`.
    let ret =
        unsafe { arch::syscall2(arch::SYS_MUNMAP, Arg::mut_ptr(ptr.as_ptr()), Arg::int(len)) };
    let _ = decode(ret)?;
    Ok(())
}

#[cfg(miri)]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn miri_alloc(size: usize, align: usize) -> *mut u8;
    fn miri_dealloc(ptr: *mut u8, size: usize, align: usize);
}

#[cfg(miri)]
#[allow(unsafe_code)]
#[doc(hidden)]
pub fn miri_map_zeroed(len: usize, align: usize) -> Result<NonNull<u8>, Errno> {
    if len == 0 || !align.is_power_of_two() {
        return Err(Errno::EINVAL);
    }

    // SAFETY: `len > 0` and `align` is a valid power of two.
    let raw = unsafe { miri_alloc(len, align) };
    let ptr = NonNull::new(raw).ok_or(Errno::ENOMEM)?;

    // Anonymous OS mappings start zero-filled; initialize to `0` so Miri verifies zeroed startup.
    // SAFETY: `ptr` was freshly allocated by `miri_alloc` for `len` bytes.
    unsafe {
        core::ptr::write_bytes(ptr.as_ptr(), 0, len);
    }

    Ok(ptr)
}

/// Releases a Miri-backed mapping created by `miri_map_zeroed`.
///
/// # Safety
///
/// `(ptr, len, align)` must match a live allocation returned by `miri_map_zeroed`.
#[cfg(miri)]
#[allow(unsafe_code)]
/// Releases memory allocated by [`miri_map_zeroed`] under Miri.
///
/// # Safety
///
/// `(ptr, len, align)` must match an active allocation returned by [`miri_map_zeroed`].
#[doc(hidden)]
pub unsafe fn miri_unmap(ptr: NonNull<u8>, len: usize, align: usize) {
    // SAFETY: Caller passes the exact `(ptr, len, align)` tuple from `miri_map_zeroed`.
    unsafe {
        miri_dealloc(ptr.as_ptr(), len, align);
    }
}

/// Resets `len` bytes at `ptr` to `Uninit` in Miri's abstract machine so stale reads across
/// arena resets or pool slot returns are flagged immediately as Undefined Behavior.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be valid for writes and have no active references protecting it.
#[cfg(miri)]
#[allow(unsafe_code)]
/// Marks `[ptr, ptr + len)` uninitialized under Miri to detect stale reads.
///
/// # Safety
///
/// `ptr` must be valid for writes of `len` bytes.
#[doc(hidden)]
pub const unsafe fn miri_mark_uninit(ptr: *mut u8, len: usize) {
    use core::mem::MaybeUninit;

    const CHUNK: usize = 65_536;
    static UNINIT_SLAB: [MaybeUninit<u8>; CHUNK] = [MaybeUninit::uninit(); CHUNK];

    // SAFETY: Caller guarantees `[ptr, ptr + len)` is valid for writes with no aliasing refs.
    let mut dst = unsafe { core::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), len) };
    while !dst.is_empty() {
        let step = if dst.len() < CHUNK { dst.len() } else { CHUNK };
        let (head, tail) = dst.split_at_mut(step);
        let (src, _) = UNINIT_SLAB.split_at(step);
        head.copy_from_slice(src);
        dst = tail;
    }
}

/// Opaque handle to Linux clock reading (vDSO fast path with `SYS_CLOCK_GETTIME` fallback).
#[derive(Clone, Copy)]
pub struct OsClockSource {
    #[cfg(not(miri))]
    vdso_fn: Option<vdso::VdsoClockGettime>,
}

impl core::fmt::Debug for OsClockSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OsClockSource")
            .field("vdso", &self.uses_vdso())
            .finish()
    }
}

impl OsClockSource {
    #[must_use]
    pub const fn syscall_only() -> Self {
        Self {
            #[cfg(not(miri))]
            vdso_fn: None,
        }
    }

    #[must_use]
    #[allow(unsafe_code)]
    pub fn from_start_info(start: crate::args::StartInfo) -> Self {
        #[cfg(not(miri))]
        {
            let vdso_fn = start
                .aux_ptr(crate::args::AuxKey::SYSINFO_EHDR)
                .and_then(|ehdr| {
                    // SAFETY: `StartInfo` is constructed exclusively from the kernel ELF loader's
                    // initial stack, so `AT_SYSINFO_EHDR` points to the kernel's immutable vDSO image.
                    unsafe { vdso::resolve_clock_gettime(ehdr) }
                });

            Self { vdso_fn }
        }

        #[cfg(miri)]
        {
            if let Some(ehdr) = start.aux_ptr(crate::args::AuxKey::SYSINFO_EHDR) {
                // SAFETY: Exercises the full vDSO ELF64 parser under Miri when `AT_SYSINFO_EHDR` is present.
                let _ = unsafe { vdso::resolve_clock_gettime_offset(ehdr) };
            }

            Self {}
        }
    }

    #[must_use]
    pub fn from_args(args: crate::ProcessArgs) -> Self {
        Self::from_start_info(args.start_info())
    }

    #[inline]
    pub fn now_nanos_os(
        self,
        clock: crate::os::time::ClockId,
    ) -> Result<u64, crate::error::OsError> {
        #[cfg(not(miri))]
        {
            const MAX_SAFE_SECS: u64 = (u64::MAX - 999_999_999) / 1_000_000_000;

            let raw_id = match clock {
                crate::os::time::ClockId::Monotonic => CLOCK_MONOTONIC,
                crate::os::time::ClockId::Boot => CLOCK_BOOTTIME,
                crate::os::time::ClockId::Wall => CLOCK_REALTIME,
            };

            let (secs, nsecs) =
                read_clock(raw_id, self.vdso_fn).map_err(crate::error::OsError::from)?;
            let secs_u64 = secs.cast_unsigned();
            if secs_u64 <= MAX_SAFE_SECS {
                return Ok(secs_u64
                    .wrapping_mul(1_000_000_000)
                    .wrapping_add(u64::from(nsecs)));
            }

            if secs < 0 {
                return Err(crate::error::OsError::invalid_input());
            }

            secs_u64
                .checked_mul(1_000_000_000)
                .and_then(|base| base.checked_add(u64::from(nsecs)))
                .ok_or_else(crate::error::OsError::invalid_input)
        }

        #[cfg(miri)]
        {
            match clock {
                crate::os::time::ClockId::Monotonic | crate::os::time::ClockId::Boot => {
                    monotonic_nanos().map_err(crate::error::OsError::from)
                }
                crate::os::time::ClockId::Wall => {
                    let (secs, nsec) = realtime_clock().map_err(crate::error::OsError::from)?;
                    let secs_u64 =
                        u64::try_from(secs).map_err(|_| crate::error::OsError::invalid_input())?;
                    secs_u64
                        .checked_mul(1_000_000_000)
                        .and_then(|b| b.checked_add(u64::from(nsec)))
                        .ok_or_else(crate::error::OsError::invalid_input)
                }
            }
        }
    }

    #[inline]
    pub fn wall_clock_os(self) -> Result<(i64, u32), crate::error::OsError> {
        self.realtime_clock().map_err(crate::error::OsError::from)
    }

    #[must_use]
    pub const fn uses_vdso(self) -> bool {
        #[cfg(not(miri))]
        {
            self.vdso_fn.is_some()
        }

        #[cfg(miri)]
        {
            false
        }
    }

    #[inline]
    pub fn monotonic_nanos(self) -> Result<u64, Errno> {
        #[cfg(not(miri))]
        {
            const MAX_SAFE_SECS: u64 = (u64::MAX - 999_999_999) / 1_000_000_000;

            let (secs, nsecs) = read_clock(CLOCK_MONOTONIC, self.vdso_fn)?;
            let secs_u64 = secs.cast_unsigned();
            if secs_u64 <= MAX_SAFE_SECS {
                return Ok(secs_u64
                    .wrapping_mul(1_000_000_000)
                    .wrapping_add(u64::from(nsecs)));
            }

            if secs < 0 {
                return Err(Errno::EINVAL);
            }

            secs_u64
                .checked_mul(1_000_000_000)
                .and_then(|base| base.checked_add(u64::from(nsecs)))
                .ok_or(Errno::EOVERFLOW)
        }

        #[cfg(miri)]
        {
            monotonic_nanos()
        }
    }

    #[inline]
    pub fn realtime_clock(self) -> Result<(i64, u32), Errno> {
        #[cfg(not(miri))]
        {
            read_clock(CLOCK_REALTIME, self.vdso_fn)
        }

        #[cfg(miri)]
        {
            realtime_clock()
        }
    }
}

#[cfg(not(miri))]
#[inline]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
fn read_clock(
    clock_id: usize,
    vdso_fn: Option<vdso::VdsoClockGettime>,
) -> Result<(i64, u32), Errno> {
    let mut ts = vdso::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    let mut used_vdso = false;
    if let Some(f) = vdso_fn {
        let id_i32 = i32::try_from(clock_id).map_err(|_| Errno::EINVAL)?;
        // SAFETY: `f` is the validated kernel vDSO `clock_gettime` function and `&raw mut ts` is writable.
        let ret = unsafe { f(id_i32, &raw mut ts) };
        if ret == 0 {
            used_vdso = true;
        } else if ret != -i32::from(Errno::ENOSYS.as_raw()) {
            let code = u16::try_from(ret.unsigned_abs()).unwrap_or(u16::MAX);
            return Err(Errno::from_raw(code));
        }
    }

    if !used_vdso {
        // SAFETY: Passes writable `&raw mut ts` with intact provenance directly into `asm!`.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_CLOCK_GETTIME,
                Arg::int(clock_id),
                Arg::mut_ptr(&raw mut ts),
            )
        };

        let _ = decode(ret)?;
    }

    let nsecs_u64 = ts.tv_nsec.cast_unsigned();
    if nsecs_u64 >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }

    Ok((ts.tv_sec, nsecs_u64 as u32))
}

/// Returns monotonic elapsed nanoseconds from `CLOCK_MONOTONIC` (matching `io_uring`, `timerfd`,
/// and `futex` monotonic clock domains).
pub fn monotonic_nanos() -> Result<u64, Errno> {
    #[cfg(not(miri))]
    {
        OsClockSource::syscall_only().monotonic_nanos()
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        static MIRI_TICKS: AtomicU64 = AtomicU64::new(1_000);
        Ok(MIRI_TICKS.fetch_add(100, Ordering::Relaxed))
    }
}

/// Returns wall-clock `(secs, subsec_nanos)` since `1970-01-01T00:00:00Z` from `CLOCK_REALTIME`.
pub fn realtime_clock() -> Result<(i64, u32), Errno> {
    #[cfg(not(miri))]
    {
        OsClockSource::syscall_only().realtime_clock()
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        static MIRI_WALL: AtomicU64 = AtomicU64::new(1_700_000_000_000_000_000);
        let ns = MIRI_WALL.fetch_add(1_000, Ordering::Relaxed);
        let secs = i64::try_from(ns / 1_000_000_000).unwrap_or(0);
        let subsec = u32::try_from(ns % 1_000_000_000).unwrap_or(0);
        Ok((secs, subsec))
    }
}

/// Reads up to `buf.len()` bytes of OS cryptographic entropy via `getrandom(2)` (`flags = 0`).
#[allow(unsafe_code)]
pub fn getrandom(buf: &mut [u8]) -> Result<usize, Errno> {
    if buf.is_empty() {
        return Ok(0);
    }

    #[cfg(not(miri))]
    {
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes with intact provenance.
        let ret = unsafe {
            arch::syscall3(
                arch::SYS_GETRANDOM,
                Arg::mut_ptr(buf.as_mut_ptr()),
                Arg::int(buf.len()),
                Arg::int(0),
            )
        };

        decode(ret)
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        // Deterministic synthetic entropy under Miri isolation so tests remain reproducible
        // while still verifying initialization and distinctness across successive calls.
        static MIRI_ENTROPY: AtomicU64 = AtomicU64::new(0x243f_6a88_85a3_08d3);

        let mut chunks = buf.chunks_exact_mut(8);
        for chunk in &mut chunks {
            let mut z = MIRI_ENTROPY
                .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
                .wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }

        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut z = MIRI_ENTROPY
                .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
                .wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            if let Some(src) = bytes.get(..rem.len()) {
                rem.copy_from_slice(src);
            }
        }

        Ok(buf.len())
    }
}

/// Fills the entirety of `buf` with OS entropy via `getrandom(2)`, retrying `EINTR` and partial reads.
pub fn getrandom_fill(mut buf: &mut [u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        match getrandom(buf) {
            Ok(0) => return Err(Errno::EAGAIN),
            Ok(n) => {
                buf = buf.get_mut(n..).ok_or(Errno::EINVAL)?;
            }
            Err(Errno::EINTR) => {}
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

/// Queries cumulative minor and major page-fault counts for the calling process (`getrusage`).
#[allow(unsafe_code)]
pub fn page_fault_counts() -> Result<PageFaults, Errno> {
    #[cfg(not(miri))]
    {
        #[repr(C)]
        struct Timeval {
            tv_sec: i64,
            tv_usec: i64,
        }

        #[repr(C)]
        struct Rusage {
            ru_utime: Timeval,
            ru_stime: Timeval,
            ru_maxrss: i64,
            ru_ixrss: i64,
            ru_idrss: i64,
            ru_isrss: i64,
            ru_minflt: i64,
            ru_majflt: i64,
            reserved: [i64; 8],
        }

        const _: () = assert!(size_of::<Rusage>() == 144);

        let mut ru = Rusage {
            ru_utime: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            ru_stime: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            ru_maxrss: 0,
            ru_ixrss: 0,
            ru_idrss: 0,
            ru_isrss: 0,
            ru_minflt: 0,
            ru_majflt: 0,
            reserved: [0; 8],
        };

        // SAFETY: Passes writable `&raw mut ru` with intact provenance directly into `asm!`.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_GETRUSAGE,
                Arg::int(RUSAGE_SELF),
                Arg::mut_ptr(&raw mut ru),
            )
        };

        let _ = decode(ret)?;

        let minor = u64::try_from(ru.ru_minflt).map_err(|_| Errno::EINVAL)?;
        let major = u64::try_from(ru.ru_majflt).map_err(|_| Errno::EINVAL)?;

        Ok(PageFaults { minor, major })
    }

    #[cfg(miri)]
    {
        Ok(PageFaults { minor: 0, major: 0 })
    }
}

/// Validates and resolves the `clock_gettime` symbol byte offset inside an in-memory ELF64 vDSO
/// byte slice, exposing the exact production ELF64 parser to deterministic & Miri fuzz suites.
#[must_use]
#[doc(hidden)]
pub fn __probe_vdso_elf(image: &[u8]) -> Option<usize> {
    vdso::resolve_clock_gettime_offset_from_slice(image)
}

/// Maps `len` bytes of a kernel ring descriptor `fd` at `offset` with `PROT_READ | PROT_WRITE`
/// and `MAP_SHARED | MAP_POPULATE`.
#[cfg(not(miri))]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn mmap_shared_fd(len: usize, fd: Fd, offset: u64) -> Result<NonNull<u8>, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    if len == 0 {
        return Err(Errno::EINVAL);
    }

    let prot = PROT_READ | PROT_WRITE;
    let flags = MAP_SHARED | MAP_POPULATE;
    let fd_isize = fd.as_raw() as isize;
    let off_usize = offset as usize;

    // SAFETY: `MAP_SHARED` without `MAP_FIXED` creates a fresh kernel ring VMA without overlapping
    // existing Rust allocations.
    let raw =
        unsafe { arch::syscall_mmap(core::ptr::null_mut(), len, prot, flags, fd_isize, off_usize) };
    let signed_addr = raw.addr().cast_signed();

    if (-4095..0).contains(&signed_addr) {
        let code = u16::try_from(signed_addr.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    NonNull::new(raw).ok_or(Errno::ENOMEM)
}

/// Closes an owned OS file descriptor (`SYS_CLOSE`).
///
/// Note: Per POSIX/Linux semantics, never retry `close(2)` on `EINTR` because the kernel fd table
/// slot has already been deallocated before signal delivery.
#[allow(unsafe_code)]
pub fn close_fd(fd: Fd) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    #[cfg(not(miri))]
    {
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `SYS_CLOSE` takes a single file descriptor integer.
        let ret = unsafe { arch::syscall1(arch::SYS_CLOSE, Arg::int(raw_fd)) };
        match decode(ret) {
            Ok(_) | Err(Errno::EINTR) => Ok(()),
            Err(err) => Err(err),
        }
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Reads up to `buf.len()` bytes from `fd` (`SYS_READ`).
#[allow(unsafe_code)]
pub fn read_fd(fd: Fd, buf: &mut [u8]) -> Result<usize, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    if buf.is_empty() {
        return Ok(0);
    }

    #[cfg(not(miri))]
    {
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `buf` is writable for `buf.len()` bytes with intact provenance.
        let ret = unsafe {
            arch::syscall3(
                arch::SYS_READ,
                Arg::int(raw_fd),
                Arg::mut_ptr(buf.as_mut_ptr()),
                Arg::int(buf.len()),
            )
        };

        decode(ret)
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Truncates or extends `fd` to `len` bytes (`SYS_FTRUNCATE`).
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn ftruncate_fd(fd: Fd, len: u64) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    if len > isize::MAX as u64 {
        return Err(Errno::EFBIG);
    }

    #[cfg(not(miri))]
    {
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `SYS_FTRUNCATE` takes `(fd, length)` integers.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_FTRUNCATE,
                Arg::int(raw_fd),
                Arg::int(len as usize),
            )
        };

        let _ = decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Creates a non-blocking `O_CLOEXEC` kernel `eventfd` (`SYS_EVENTFD2`).
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn eventfd_create() -> Result<Fd, Errno> {
    #[cfg(not(miri))]
    {
        let flags = O_CLOEXEC | O_NONBLOCK;
        // SAFETY: `eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK)` takes two integer arguments.
        let ret = unsafe { arch::syscall2(arch::SYS_EVENTFD2, Arg::int(0), Arg::int(flags)) };
        let fd_num = decode(ret)?;
        Ok(Fd::from_raw(fd_num as i32))
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Creates a non-blocking `O_CLOEXEC` unidirectional pipe `(read_fd, write_fd)` (`SYS_PIPE2`).
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn pipe_nonblock() -> Result<(Fd, Fd), Errno> {
    #[cfg(not(miri))]
    {
        let mut fds = [-1i32; 2];
        let flags = O_CLOEXEC | O_NONBLOCK;
        // SAFETY: `fds` points to writable `[i32; 2]` on stack.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_PIPE2,
                Arg::mut_ptr(fds.as_mut_ptr()),
                Arg::int(flags),
            )
        };

        let _ = decode(ret)?;
        Ok((Fd::from_raw(fds[0]), Fd::from_raw(fds[1])))
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Creates a standard `O_CLOEXEC` unidirectional pipe `(read_fd, write_fd)` (`SYS_PIPE2`).
///
/// Omits `O_NONBLOCK` so child processes inherit standard POSIX blocking stdio while `io_uring`
/// uses `IOCB_NOWAIT` + poll natively on the parent end.
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn pipe_cloexec() -> Result<(Fd, Fd), Errno> {
    #[cfg(not(miri))]
    {
        let mut fds = [-1i32; 2];
        let flags = O_CLOEXEC;
        // SAFETY: `fds` points to writable `[i32; 2]` on stack.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_PIPE2,
                Arg::mut_ptr(fds.as_mut_ptr()),
                Arg::int(flags),
            )
        };

        let _ = decode(ret)?;
        Ok((Fd::from_raw(fds[0]), Fd::from_raw(fds[1])))
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Returns the calling process ID (`TGID`) via `SYS_GETPID`.
#[must_use]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn current_pid() -> u32 {
    #[cfg(not(miri))]
    {
        // SAFETY: `SYS_GETPID` takes zero arguments and always succeeds.
        let ret = unsafe { arch::syscall0(arch::SYS_GETPID) };
        ret.cast_unsigned() as u32
    }

    #[cfg(miri)]
    {
        1
    }
}

/// Returns the parent process ID via `SYS_GETPPID`.
#[must_use]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn parent_pid() -> u32 {
    #[cfg(not(miri))]
    {
        // SAFETY: `SYS_GETPPID` takes zero arguments and always succeeds.
        let ret = unsafe { arch::syscall0(arch::SYS_GETPPID) };
        ret.cast_unsigned() as u32
    }

    #[cfg(miri)]
    {
        0
    }
}

/// Blocks the signals in `set` on the calling thread (`SIG_BLOCK`), returning the previous [`clone::SigSet`].
#[allow(unsafe_code)]
pub fn block_signals(set: clone::SigSet) -> Result<clone::SigSet, Errno> {
    #[cfg(not(miri))]
    {
        const SIG_BLOCK: usize = 0;
        let mut prev = clone::SigSet::empty();
        // SAFETY: `set` and `prev` are 8-byte `kernel_sigset_t` stack buffers.
        let ret = unsafe {
            arch::syscall4(
                arch::SYS_RT_SIGPROCMASK,
                Arg::int(SIG_BLOCK),
                Arg::ptr(&raw const set),
                Arg::mut_ptr(&raw mut prev),
                Arg::int(8),
            )
        };

        let _ = decode(ret)?;
        Ok(prev)
    }

    #[cfg(miri)]
    {
        let _ = set;
        Ok(clone::SigSet::empty())
    }
}

/// Opens a new `SFD_NONBLOCK | SFD_CLOEXEC` `signalfd4` (`existing == None`) or reconfigures an
/// existing `signalfd` in place (`existing == Some(fd)`).
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn signalfd_open_or_update(existing: Option<Fd>, mask: clone::SigSet) -> Result<Fd, Errno> {
    #[cfg(not(miri))]
    {
        let ufd = match existing {
            Some(fd) if fd.as_raw() >= 0 => fd.as_raw().cast_unsigned() as usize,
            Some(_) => return Err(Errno::EBADF),
            None => usize::MAX, // `(unsigned int)-1` / `-1isize as usize`
        };

        let flags = O_CLOEXEC | O_NONBLOCK;
        // SAFETY: `mask` is a valid 8-byte `kernel_sigset_t` on stack.
        let ret = unsafe {
            arch::syscall4_ro(
                arch::SYS_SIGNALFD4,
                Arg::int(ufd),
                Arg::ptr(&raw const mask),
                Arg::int(8),
                Arg::int(flags),
            )
        };

        let raw = decode(ret)?;
        Ok(Fd::from_raw(raw as i32))
    }

    #[cfg(miri)]
    {
        let _ = (existing, mask);
        Err(Errno::ENOSYS)
    }
}

/// Sends signal `signo` to process `pid` via `SYS_KILL`.
#[allow(unsafe_code)]
pub fn send_signal_pid(pid: u32, signo: u32) -> Result<(), Errno> {
    if pid == 0 || signo == 0 || signo > 64 {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        // SAFETY: `kill(pid, sig)` takes two integer arguments.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_KILL,
                Arg::int(pid as usize),
                Arg::int(signo as usize),
            )
        };

        let _ = decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Sends signal `signo` to `thread_id` inside `group_pid` via `SYS_TGKILL`.
#[allow(unsafe_code)]
pub fn send_signal_thread(group_pid: u32, thread_id: u32, signo: u32) -> Result<(), Errno> {
    if group_pid == 0 || thread_id == 0 || signo == 0 || signo > 64 {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        // SAFETY: `tgkill(tgid, tid, sig)` takes three integer arguments.
        let ret = unsafe {
            arch::syscall3(
                arch::SYS_TGKILL,
                Arg::int(group_pid as usize),
                Arg::int(thread_id as usize),
                Arg::int(signo as usize),
            )
        };

        let _ = decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Sends signal `signo` to the process referenced by `pidfd` via `SYS_PIDFD_SEND_SIGNAL` (race-free
/// against PID wrap/reuse).
#[allow(unsafe_code)]
pub fn pidfd_send_signal(pidfd: Fd, signo: u32) -> Result<(), Errno> {
    if pidfd.as_raw() < 0 || signo == 0 || signo > 64 {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        let raw_fd = pidfd.as_raw().cast_unsigned() as usize;
        // SAFETY: `info = null`, `flags = 0` sends `signo` directly via `pidfd_send_signal(2)`.
        let ret = unsafe {
            arch::syscall4_ro(
                arch::SYS_PIDFD_SEND_SIGNAL,
                Arg::int(raw_fd),
                Arg::int(signo as usize),
                Arg::ptr(core::ptr::null::<u8>()),
                Arg::int(0),
            )
        };

        let _ = decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Reaps an exited child process via `waitid(P_PIDFD, pidfd, ..., WEXITED | __WALL)`.
/// When `nohang == true` and the child is still running, returns `Ok(None)`.
#[allow(unsafe_code)]
pub fn waitid_pidfd(pidfd: Fd, nohang: bool) -> Result<Option<clone::ChildExitStatus>, Errno> {
    if pidfd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    #[cfg(not(miri))]
    {
        const P_PIDFD: usize = 3;
        const WNOHANG: usize = 1;
        const WEXITED: usize = 4;
        const WALL: usize = 0x4000_0000;
        const CLD_EXITED: i32 = 1;
        const CLD_KILLED: i32 = 2;
        const CLD_DUMPED: i32 = 3;

        #[repr(C, align(8))]
        struct SigInfoBuf([u8; 128]);

        let raw_fd = pidfd.as_raw().cast_unsigned() as usize;
        let opts = WEXITED | WALL | if nohang { WNOHANG } else { 0 };
        let mut siginfo = SigInfoBuf([0u8; 128]);

        loop {
            // SAFETY: `siginfo` is a 128-byte, 8-byte aligned writable `siginfo_t` on stack.
            let ret = unsafe {
                arch::syscall5(
                    arch::SYS_WAITID,
                    Arg::int(P_PIDFD),
                    Arg::int(raw_fd),
                    Arg::mut_ptr(siginfo.0.as_mut_ptr()),
                    Arg::int(opts),
                    Arg::mut_ptr(core::ptr::null_mut::<u8>()),
                )
            };

            match decode(ret) {
                Ok(_) => break,
                Err(Errno::EINTR) => {}
                Err(err) => return Err(err),
            }
        }

        let si_signo = i32::from_ne_bytes([siginfo.0[0], siginfo.0[1], siginfo.0[2], siginfo.0[3]]);
        if si_signo == 0 {
            return Ok(None);
        }

        let si_code =
            i32::from_ne_bytes([siginfo.0[8], siginfo.0[9], siginfo.0[10], siginfo.0[11]]);
        let si_status =
            i32::from_ne_bytes([siginfo.0[24], siginfo.0[25], siginfo.0[26], siginfo.0[27]]);

        if si_code == CLD_EXITED {
            Ok(Some(clone::ChildExitStatus::Exited(si_status)))
        } else if si_code == CLD_KILLED || si_code == CLD_DUMPED {
            Ok(Some(clone::ChildExitStatus::Signaled(si_status)))
        } else {
            Err(Errno::EPROTO)
        }
    }

    #[cfg(miri)]
    {
        let _ = nohang;
        Err(Errno::ENOSYS)
    }
}

/// Reaps an exited child process by PID (`waitid(P_PID, pid, ..., WEXITED | __WALL)`).
#[allow(unsafe_code)]
#[cfg_attr(miri, allow(dead_code))]
pub(crate) fn reap_pid_blocking(pid: u32) {
    #[cfg(not(miri))]
    {
        const P_PID: usize = 1;
        const WEXITED: usize = 4;
        const WALL: usize = 0x4000_0000;

        #[repr(C, align(8))]
        struct SigInfoBuf([u8; 128]);

        let mut siginfo = SigInfoBuf([0u8; 128]);
        loop {
            // SAFETY: `siginfo` is a 128-byte, 8-byte aligned writable `siginfo_t` on stack.
            let ret = unsafe {
                arch::syscall5(
                    arch::SYS_WAITID,
                    Arg::int(P_PID),
                    Arg::int(pid as usize),
                    Arg::mut_ptr(siginfo.0.as_mut_ptr()),
                    Arg::int(WEXITED | WALL),
                    Arg::mut_ptr(core::ptr::null_mut::<u8>()),
                )
            };

            match decode(ret) {
                Err(Errno::EINTR) => {}
                Ok(_) | Err(_) => break,
            }
        }
    }

    #[cfg(miri)]
    {
        let _ = pid;
    }
}

/// Low-level child setup & `execveat` parameters passed to [`spawn_execveat_pidfd`].
#[derive(Clone, Copy)]
#[cfg_attr(miri, allow(dead_code))]
#[derive(Debug)]
pub struct RawProcessSpawnSpec<'a> {
    pub exec_dfd: i32,
    pub exec_path: &'a CStr,
    pub exec_flags: u32,
    pub argv_ptrs: &'a [CStrPtr<'a>],
    pub envp_ptrs: &'a [CStrPtr<'a>],
    pub stdin_fd: Option<Fd>,
    pub stdout_fd: Option<Fd>,
    pub stderr_fd: Option<Fd>,
    pub cwd_fd: Option<Fd>,
    pub child_sigmask: clone::SigSet,
    pub pdeathsig: Option<u32>,
}

/// Spawns an isolated child process via `clone3(CLONE_PIDFD)` and `execveat`.
///
/// Falls back to `SYS_CLONE` + `SYS_PIDFD_OPEN` on `ENOSYS`, applies stdio/cwd/sigmask and
/// `PR_SET_PDEATHSIG` in the child, and returns `(pid, pidfd, exec_err_read_fd)`.
///
/// Reading `exec_err_read_fd` yields `0` bytes (`EOF`) when `execveat` succeeded (`O_CLOEXEC`), or
/// `2` little-endian bytes encoding the child's `Errno` if setup/`execveat` failed.
#[allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn spawn_execveat_pidfd(spec: &RawProcessSpawnSpec<'_>) -> Result<(u32, Fd, Fd), Errno> {
    if !spec.argv_ptrs.last().is_some_and(|p| p.is_null())
        || !spec.envp_ptrs.last().is_some_and(|p| p.is_null())
    {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        const F_DUPFD_CLOEXEC: usize = 1030;
        const PR_SET_PDEATHSIG: usize = 1;

        let (err_rx, err_tx) = pipe_cloexec()?;
        let expected_ppid = current_pid();
        let mut raw_pidfd: i32 = -1;

        let cl_args = clone::CloneArgs {
            flags: clone::CLONE_PIDFD,
            pidfd: (&raw mut raw_pidfd).addr() as u64,
            exit_signal: 0,
            ..clone::CloneArgs::default()
        };

        // SAFETY: Non-`CLONE_VM` `clone3(CLONE_PIDFD)` forks a COW address-space copy.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_CLONE3,
                Arg::ptr(&raw const cl_args),
                Arg::int(clone::CLONE_ARGS_SIZE_VER0),
            )
        };

        let mut used_fallback_no_pidfd = false;
        let child_res = match decode(ret) {
            Ok(pid) => Ok(pid),
            Err(Errno::ENOSYS | Errno::EPERM) => {
                let flags_with_pidfd = usize::try_from(clone::CLONE_PIDFD).unwrap_or(0);
                // SAFETY: Non-`CLONE_VM` `SYS_CLONE` fallback with `CLONE_PIDFD`.
                let fb_ret = unsafe {
                    arch::syscall5(
                        arch::SYS_CLONE,
                        Arg::int(flags_with_pidfd),
                        Arg::int(0),
                        Arg::mut_ptr(&raw mut raw_pidfd),
                        Arg::int(0),
                        Arg::int(0),
                    )
                };

                match decode(fb_ret) {
                    Ok(pid) => Ok(pid),
                    Err(Errno::EINVAL | Errno::ENOSYS) => {
                        used_fallback_no_pidfd = true;
                        // SAFETY: Plain `clone(0)` + parent `pidfd_open` fallback.
                        let plain_ret = unsafe {
                            arch::syscall5(
                                arch::SYS_CLONE,
                                Arg::int(0),
                                Arg::int(0),
                                Arg::mut_ptr(core::ptr::null_mut::<i32>()),
                                Arg::int(0),
                                Arg::int(0),
                            )
                        };

                        decode(plain_ret)
                    }
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        let pid_usize = match child_res {
            Ok(p) => p,
            Err(err) => {
                let _ = close_fd(err_rx);
                let _ = close_fd(err_tx);
                return Err(err);
            }
        };

        if pid_usize == 0 {
            // === Child process (single-threaded COW copy; zero heap, only raw syscalls) ===
            let _ = close_fd(err_rx);
            let mut err_report_fd = err_tx;
            let child_err = (|| -> Errno {
                if let Some(sig) = spec.pdeathsig {
                    // SAFETY: `prctl(PR_SET_PDEATHSIG, sig)` takes integer arguments.
                    let pr = unsafe {
                        arch::syscall2(
                            arch::SYS_PRCTL,
                            Arg::int(PR_SET_PDEATHSIG),
                            Arg::int(sig as usize),
                        )
                    };

                    if let Err(e) = decode(pr) {
                        return e;
                    }

                    if parent_pid() != expected_ppid {
                        exit_group(128 + (sig as i32));
                    }
                }

                if let Err(e) = clone::restore_sigmask(spec.child_sigmask) {
                    return e;
                }

                if let Some(cwd) = spec.cwd_fd {
                    if cwd.as_raw() < 0 {
                        return Errno::EBADF;
                    }

                    // SAFETY: `fchdir(fd)` takes one unsigned fd argument.
                    let fc = unsafe {
                        arch::syscall1(
                            arch::SYS_FCHDIR,
                            Arg::int(cwd.as_raw().cast_unsigned() as usize),
                        )
                    };

                    if let Err(e) = decode(fc) {
                        return e;
                    }
                }

                // Relocate `err_tx`, `exec_dfd`, and any source stdio fd in `0..=2` above `2`
                // via `F_DUPFD_CLOEXEC(min_fd = 3)` so `dup3` onto `0/1/2` never clobbers a source!
                let dup_above_2 = |fd: i32| -> Result<i32, Errno> {
                    if fd < 0 {
                        return Ok(fd);
                    }

                    if fd >= 3 {
                        return Ok(fd);
                    }

                    // SAFETY: `fcntl(fd, F_DUPFD_CLOEXEC, 3)` takes three integer arguments.
                    let r = unsafe {
                        arch::syscall3(
                            arch::SYS_FCNTL,
                            Arg::int(fd.cast_unsigned() as usize),
                            Arg::int(F_DUPFD_CLOEXEC),
                            Arg::int(3),
                        )
                    };

                    decode(r).map(|v| v as i32)
                };

                let safe_err_tx = match dup_above_2(err_tx.as_raw()) {
                    Ok(fd) => fd,
                    Err(e) => return e,
                };

                err_report_fd = Fd::from_raw(safe_err_tx);
                let safe_exec_dfd = if spec.exec_dfd >= 0 {
                    match dup_above_2(spec.exec_dfd) {
                        Ok(fd) => fd,
                        Err(e) => return e,
                    }
                } else {
                    spec.exec_dfd
                };

                let targets = [
                    (0i32, spec.stdin_fd),
                    (1i32, spec.stdout_fd),
                    (2i32, spec.stderr_fd),
                ];

                let mut safe_sources = [-1i32; 3];
                for (i, &(_target_fd, src_opt)) in targets.iter().enumerate() {
                    if let Some(src_fd) = src_opt {
                        let raw_s = src_fd.as_raw();
                        if raw_s < 0 {
                            return Errno::EBADF;
                        }

                        // Relocate above 2 (also clears `O_CLOEXEC` if `raw_s == target_fd`).
                        let relocated = match dup_above_2(raw_s) {
                            Ok(fd) => fd,
                            Err(e) => return e,
                        };

                        if let Some(slot) = safe_sources.get_mut(i) {
                            *slot = relocated;
                        }
                    }
                }

                for (i, &(target_fd, src_opt)) in targets.iter().enumerate() {
                    if src_opt.is_some() {
                        let src_raw = safe_sources.get(i).copied().unwrap_or(-1);
                        // SAFETY: `dup3(oldfd, newfd, 0)` installs `target_fd` without `O_CLOEXEC`.
                        let dr = unsafe {
                            arch::syscall3(
                                arch::SYS_DUP3,
                                Arg::int(src_raw.cast_unsigned() as usize),
                                Arg::int(target_fd.cast_unsigned() as usize),
                                Arg::int(0),
                            )
                        };

                        if let Err(e) = decode(dr) {
                            return e;
                        }
                    }
                }

                // SAFETY: `exec_path` is a valid `&CStr`, `argv_ptrs` and `envp_ptrs` are
                // NULL-terminated arrays of valid `CStrPtr<'_>`s.
                let ex_ret = unsafe {
                    arch::syscall5_ro(
                        arch::SYS_EXECVEAT,
                        Arg::int(safe_exec_dfd.cast_unsigned() as usize),
                        Arg::ptr(spec.exec_path.as_ptr()),
                        Arg::ptr(spec.argv_ptrs.as_ptr()),
                        Arg::ptr(spec.envp_ptrs.as_ptr()),
                        Arg::int(spec.exec_flags as usize),
                    )
                };

                match decode(ex_ret) {
                    Ok(_) => Errno::EINVAL,
                    Err(e) => e,
                }
            })();

            let code_bytes = child_err.as_raw().to_le_bytes();
            let _ = write_all(err_report_fd, &code_bytes);
            exit_group(127)
        }

        // === Parent process ===
        let _ = close_fd(err_tx);
        let pid_u32 = pid_usize as u32;
        if used_fallback_no_pidfd || raw_pidfd < 0 {
            // SAFETY: `pidfd_open(pid, 0)` opens a `CLOEXEC` pidfd for `pid_usize`.
            let pf_ret =
                unsafe { arch::syscall2(arch::SYS_PIDFD_OPEN, Arg::int(pid_usize), Arg::int(0)) };
            match decode(pf_ret) {
                Ok(fd_u) => raw_pidfd = fd_u as i32,
                Err(err) => {
                    let _ = send_signal_pid(pid_u32, 9);
                    let _ = close_fd(err_rx);
                    reap_pid_blocking(pid_u32);
                    return Err(err);
                }
            }
        }

        Ok((pid_u32, Fd::from_raw(raw_pidfd), err_rx))
    }

    #[cfg(miri)]
    {
        let _ = spec;
        Err(Errno::ENOSYS)
    }
}

#[repr(C)]
#[cfg(not(miri))]
struct RawOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Safe `SYS_OPENAT2` wrapper accepting a validated [`CStr`] path and `open_how` fields.
#[cfg(not(miri))]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn openat2_raw(
    dir_fd: i32,
    path: &CStr,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<Fd, Errno> {
    let dfd = dir_fd.cast_unsigned() as usize;
    let how = RawOpenHow {
        flags,
        mode,
        resolve,
    };

    // SAFETY: `path` is a valid NUL-terminated `CStr` and `how` is a valid 24-byte `open_how`.
    let ret = unsafe {
        arch::syscall4_ro(
            arch::SYS_OPENAT2,
            Arg::int(dfd),
            Arg::ptr(path.as_ptr()),
            Arg::ptr(&raw const how),
            Arg::int(size_of::<RawOpenHow>()),
        )
    };

    let raw = decode(ret)?;
    Ok(Fd::from_raw(raw as i32))
}

/// Safe `SYS_MKDIRAT` wrapper accepting a validated [`CStr`] path.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn mkdirat_raw(dir_fd: i32, path: &CStr, mode: u32) -> Result<(), Errno> {
    let dfd = dir_fd.cast_unsigned() as usize;
    // SAFETY: `path` is a valid NUL-terminated `CStr`.
    let ret = unsafe {
        arch::syscall3_ro(
            arch::SYS_MKDIRAT,
            Arg::int(dfd),
            Arg::ptr(path.as_ptr()),
            Arg::int(mode as usize),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Safe `SYS_UNLINKAT` wrapper accepting a validated [`CStr`] path.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn unlinkat_raw(dir_fd: i32, path: &CStr, flags: u32) -> Result<(), Errno> {
    let dfd = dir_fd.cast_unsigned() as usize;
    // SAFETY: `path` is a valid NUL-terminated `CStr`.
    let ret = unsafe {
        arch::syscall3_ro(
            arch::SYS_UNLINKAT,
            Arg::int(dfd),
            Arg::ptr(path.as_ptr()),
            Arg::int(flags as usize),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Safe `SYS_SYMLINKAT` wrapper accepting validated [`CStr`] target and link paths.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn symlinkat_raw(target: &CStr, new_dir_fd: i32, link: &CStr) -> Result<(), Errno> {
    let dfd = new_dir_fd.cast_unsigned() as usize;
    // SAFETY: `target` and `link` are valid NUL-terminated `CStr`s.
    let ret = unsafe {
        arch::syscall3_ro(
            arch::SYS_SYMLINKAT,
            Arg::ptr(target.as_ptr()),
            Arg::int(dfd),
            Arg::ptr(link.as_ptr()),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Raw `SYS_SOCKET` wrapper.
#[cfg(not(miri))]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn socket_raw(domain: usize, ty: usize, protocol: usize) -> Result<Fd, Errno> {
    // SAFETY: `socket(domain, type, protocol)` takes three integer arguments.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_SOCKET,
            Arg::int(domain),
            Arg::int(ty),
            Arg::int(protocol),
        )
    };

    Ok(Fd::from_raw(decode(ret)? as i32))
}

/// Raw `SYS_SETSOCKOPT` wrapper.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn setsockopt_raw(fd: Fd, level: usize, optname: usize, val: &[u8]) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    // SAFETY: `val` is readable for `val.len()` bytes.
    let ret = unsafe {
        arch::syscall5_ro(
            arch::SYS_SETSOCKOPT,
            Arg::int(raw_fd),
            Arg::int(level),
            Arg::int(optname),
            Arg::ptr(val.as_ptr()),
            Arg::int(val.len()),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Raw `SYS_BIND` wrapper.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn bind_raw(fd: Fd, addr: &[u8]) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    // SAFETY: `addr` is readable for `addr.len()` bytes.
    let ret = unsafe {
        arch::syscall3_ro(
            arch::SYS_BIND,
            Arg::int(raw_fd),
            Arg::ptr(addr.as_ptr()),
            Arg::int(addr.len()),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Raw `SYS_CONNECT` wrapper.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn connect_raw(fd: Fd, addr: &[u8]) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    // SAFETY: `addr` is readable for `addr.len()` bytes.
    let ret = unsafe {
        arch::syscall3_ro(
            arch::SYS_CONNECT,
            Arg::int(raw_fd),
            Arg::ptr(addr.as_ptr()),
            Arg::int(addr.len()),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Raw `SYS_LISTEN` wrapper.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub fn listen_raw(fd: Fd, backlog: u32) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    // SAFETY: `listen(fd, backlog)` takes two integer arguments.
    let ret = unsafe {
        arch::syscall2(
            arch::SYS_LISTEN,
            Arg::int(raw_fd),
            Arg::int(backlog as usize),
        )
    };

    let _ = decode(ret)?;
    Ok(())
}

/// Raw `SYS_GETSOCKNAME` wrapper writing the kernel `sockaddr` into `out` and returning its byte length.
#[cfg(not(miri))]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn getsockname_raw(fd: Fd, out: &mut [u8]) -> Result<u32, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    let mut addrlen = u32::try_from(out.len()).unwrap_or(u32::MAX);
    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    // SAFETY: `out` is writable for `addrlen` bytes and `addrlen` is writable on stack.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_GETSOCKNAME,
            Arg::int(raw_fd),
            Arg::mut_ptr(out.as_mut_ptr()),
            Arg::mut_ptr(&raw mut addrlen),
        )
    };

    let _ = decode(ret)?;
    Ok(addrlen)
}

/// Raw `SYS_GETPEERNAME` wrapper writing the peer `sockaddr` into `out` and returning its byte length.
#[cfg(not(miri))]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn getpeername_raw(fd: Fd, out: &mut [u8]) -> Result<u32, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    let mut addrlen = u32::try_from(out.len()).unwrap_or(u32::MAX);
    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    // SAFETY: `out` is writable for `addrlen` bytes and `addrlen` is writable on stack.
    let ret = unsafe {
        arch::syscall3(
            arch::SYS_GETPEERNAME,
            Arg::int(raw_fd),
            Arg::mut_ptr(out.as_mut_ptr()),
            Arg::mut_ptr(&raw mut addrlen),
        )
    };

    let _ = decode(ret)?;
    Ok(addrlen)
}

/// Raw `SYS_IO_URING_SETUP` wrapper.
///
/// # Safety
///
/// `params_ptr` must point to a writable kernel `io_uring_params` struct (`120` bytes).
#[cfg(not(miri))]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub unsafe fn io_uring_setup_raw(entries: u32, params_ptr: *mut u8) -> Result<Fd, Errno> {
    // SAFETY: Caller guarantees `params_ptr` points to a valid writable `io_uring_params`.
    let ret = unsafe {
        arch::syscall2(
            arch::SYS_IO_URING_SETUP,
            Arg::int(entries as usize),
            Arg::mut_ptr(params_ptr),
        )
    };

    let raw = decode(ret)?;
    Ok(Fd::from_raw(raw as i32))
}

/// Raw `SYS_IO_URING_ENTER` wrapper.
///
/// # Safety
///
/// `arg` must be null or point to a valid kernel struct matching `flags` for `argsz` bytes.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub unsafe fn io_uring_enter_raw(
    ring_id: u32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    arg: *const u8,
    argsz: usize,
) -> Result<usize, Errno> {
    // SAFETY: Caller guarantees `arg`/`argsz` validity for `flags`.
    let ret = unsafe {
        arch::syscall6(
            arch::SYS_IO_URING_ENTER,
            Arg::int(ring_id as usize),
            Arg::int(to_submit as usize),
            Arg::int(min_complete as usize),
            Arg::int(flags as usize),
            Arg::ptr(arg),
            Arg::int(argsz),
        )
    };

    decode(ret)
}

/// Raw `SYS_IO_URING_REGISTER` wrapper.
///
/// # Safety
///
/// `arg` and `nr_args` must match the kernel contract for `opcode`.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub unsafe fn io_uring_register_raw(
    ring_id: u32,
    opcode: u32,
    arg: *mut u8,
    nr_args: usize,
) -> Result<usize, Errno> {
    // SAFETY: Caller guarantees `arg`/`nr_args` match `opcode`.
    let ret = unsafe {
        arch::syscall4(
            arch::SYS_IO_URING_REGISTER,
            Arg::int(ring_id as usize),
            Arg::int(opcode as usize),
            Arg::mut_ptr(arg),
            Arg::int(nr_args),
        )
    };

    decode(ret)
}

/// Opens `/dev/null` `O_RDWR | O_CLOEXEC` via `SYS_OPENAT2` for child `StdioSpec::Null` redirection.
pub fn open_dev_null_rdwr() -> Result<Fd, Errno> {
    #[cfg(not(miri))]
    {
        openat2_raw(
            AT_FDCWD_RAW,
            c"/dev/null",
            O_RDWR | (O_CLOEXEC as u64),
            0,
            0,
        )
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}
