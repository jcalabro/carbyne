#![no_std]
#![no_main]
#![allow(unsafe_code)]

//! Exercises hostile loader and kernel startup conditions that normal shell invocation
//! never reaches:
//! 1. Jumping directly into `_start` from user mode with a misaligned stack (`sp % 16 == 8`),
//!    `RFLAGS.DF = 1` (`std` on `x86_64`), and garbage in `rbp`/`rdx` (`x29`/`x30`/`x0` on `aarch64`).
//! 2. `execve` of our own binary with `argv = [NULL]` (`argc == 0`).
//! 3. `seccomp-bpf` filter blocking `SYS_exit_group` with `EPERM`, verifying fallback
//!    to `SYS_exit` with exact exit status propagation (`42`).

#[cfg(not(target_os = "linux"))]
carbyne::entry!(main);

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne::ProcessArgs) -> i32 {
    let _ = carbyne::write_stdout_all(b"kernel_edge_runner skipped (linux-only)\n");
    0
}

#[cfg(target_os = "linux")]
mod linux_only {
    use carbyne::alloc::{GuardPolicy, MapConfig, MemoryMap};
    use carbyne::net::{
        IpAddr, Ipv4Addr, Ipv6Addr, SockAddrStorage, SocketAddr, SocketAddrV4, SocketAddrV6,
    };
    use carbyne::os::linux::{AuxKey, aux_value};
    use carbyne::path::{FilePath, OpenHow, ResolveFlags};
    use carbyne::{ErrorKind, ProcessArgs};
    use core::cell::UnsafeCell;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    carbyne::entry!(main);

    static IN_DIRTY_REENTRY: AtomicBool = AtomicBool::new(false);

    const SIGCHLD: usize = 17;
    const PR_SET_DUMPABLE: usize = 4;
    const PR_SET_SECCOMP: usize = 22;
    const PR_SET_NO_NEW_PRIVS: usize = 38;
    const SECCOMP_MODE_FILTER: usize = 2;

    const EACCES: isize = -13;
    const EINVAL: isize = -22;
    const ENOSYS: isize = -38;

    #[cfg(target_arch = "x86_64")]
    const SYS_CLONE: usize = 56;

    #[cfg(target_arch = "x86_64")]
    const SYS_EXECVE: usize = 59;

    #[cfg(target_arch = "x86_64")]
    const SYS_WAIT4: usize = 61;

    #[cfg(target_arch = "x86_64")]
    const SYS_PRCTL: usize = 157;

    #[cfg(target_arch = "x86_64")]
    const SYS_ARCH_PRCTL: usize = 158;

    #[cfg(target_arch = "x86_64")]
    const ARCH_SHSTK_ENABLE: usize = 0x5001;

    #[cfg(target_arch = "x86_64")]
    const ARCH_SHSTK_SHSTK: usize = 0x1;

    #[cfg(target_arch = "x86_64")]
    const TARGET_EXIT_GROUP: u32 = 231;

    #[cfg(target_arch = "aarch64")]
    const SYS_CLONE: usize = 220;

    #[cfg(target_arch = "aarch64")]
    const SYS_EXECVE: usize = 221;

    #[cfg(target_arch = "aarch64")]
    const SYS_WAIT4: usize = 260;

    #[cfg(target_arch = "aarch64")]
    const SYS_PRCTL: usize = 167;

    #[cfg(target_arch = "aarch64")]
    const TARGET_EXIT_GROUP: u32 = 94;

    #[cfg(target_arch = "x86_64")]
    unsafe fn raw_syscall5(
        nr: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    ) -> isize {
        let ret: isize;

        // SAFETY: Caller upholds syscall contract for `nr`.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") nr => ret,
                in("rdi") a1,
                in("rsi") a2,
                in("rdx") a3,
                in("r10") a4,
                in("r8") a5,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }

        ret
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn raw_syscall5(
        nr: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    ) -> isize {
        let ret: isize;

        // SAFETY: Caller upholds syscall contract for `nr`.
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") nr,
                inlateout("x0") a1 => ret,
                in("x1") a2,
                in("x2") a3,
                in("x3") a4,
                in("x4") a5,
                options(nostack),
            );
        }

        ret
    }

    fn fork_process() -> Result<usize, i32> {
        // SAFETY: `clone(SIGCHLD, 0, 0, 0, 0)` performs a standard process `fork`.
        let ret = unsafe { raw_syscall5(SYS_CLONE, SIGCHLD, 0, 0, 0, 0) };

        if ret < 0 {
            return Err(10);
        }

        Ok(ret.cast_unsigned())
    }

    fn wait_exit_code(pid: usize) -> Result<i32, i32> {
        let mut status: i32 = 0;

        // SAFETY: `wait4(pid, &mut status, 0, NULL)` waits for `pid` and writes `status`.
        let ret = unsafe { raw_syscall5(SYS_WAIT4, pid, (&raw mut status).addr(), 0, 0, 0) };

        if ret < 0 {
            return Err(11);
        }

        if (status & 0x7f) != 0 {
            return Err(12);
        }

        Ok((status >> 8) & 0xff)
    }

    fn wait_term_signal(pid: usize) -> Result<i32, i32> {
        let mut status: i32 = 0;

        // SAFETY: `wait4(pid, &mut status, 0, NULL)` waits for `pid` and writes `status`.
        let ret = unsafe { raw_syscall5(SYS_WAIT4, pid, (&raw mut status).addr(), 0, 0, 0) };

        if ret < 0 {
            return Err(13);
        }

        let sig = status & 0x7f;
        if sig == 0 || sig == 0x7f {
            return Err(14);
        }

        Ok(sig)
    }

    #[repr(C, align(16))]
    struct DirtyStackArena {
        slots: [*const u8; 8192],
    }

    struct SyncArena(UnsafeCell<DirtyStackArena>);

    // SAFETY: Only touched inside single-threaded forked child before jumping to `_start`.
    unsafe impl Sync for SyncArena {}

    static DIRTY_ARENA: SyncArena = SyncArena(UnsafeCell::new(DirtyStackArena {
        slots: [ptr::null(); 8192],
    }));

    /// Forks a child that deliberately corrupts `DF`, `rbp`, `rdx`, and 16-byte stack
    /// alignment (`sp % 16 == 8`), then jumps directly to `_start`!
    fn test_dirty_loader_jump() -> Result<(), i32> {
        const ARG0: *const u8 = c"dirty_loader".as_ptr().cast::<u8>();
        const ARG1: *const u8 = c"--dirty-check".as_ptr().cast::<u8>();
        const ENV0: *const u8 = c"DIRTY_LOADER=active".as_ptr().cast::<u8>();
        // Odd slot index inside a 16-byte-aligned `[usize; 8192]` guarantees `sp % 16 == 8`.
        const ODD_BASE: usize = 7169;

        let pid = fork_process()?;
        if pid == 0 {
            IN_DIRTY_REENTRY.store(true, Ordering::SeqCst);

            // SAFETY: Exclusive access inside freshly forked single-threaded child before `_start`.
            let arena = unsafe { &mut *DIRTY_ARENA.0.get() };

            arena.slots[ODD_BASE] = ptr::without_provenance(2);
            arena.slots[ODD_BASE + 1] = ARG0;
            arena.slots[ODD_BASE + 2] = ARG1;
            arena.slots[ODD_BASE + 3] = ptr::null();

            arena.slots[ODD_BASE + 4] = ENV0;
            arena.slots[ODD_BASE + 5] = ptr::null();

            arena.slots[ODD_BASE + 6] = ptr::without_provenance(AuxKey::PAGESZ.as_raw());
            arena.slots[ODD_BASE + 7] = ptr::without_provenance(4096);
            arena.slots[ODD_BASE + 8] = ptr::without_provenance(AuxKey::NULL.as_raw());
            arena.slots[ODD_BASE + 9] = ptr::null();

            let sp = (&raw const arena.slots[ODD_BASE]).addr();
            if sp % 16 != 8 {
                carbyne::exit(91);
            }

            let start_fn = carbyne::__carbyne_start;

            #[cfg(target_arch = "x86_64")]
            // SAFETY: Switches to valid 64 KiB stack arena, sets hostile `DF=1` and garbage
            // registers, and jumps directly to `_start`.
            unsafe {
                core::arch::asm!(
                    "mov rsp, {odd_sp}",
                    "mov rbp, {garbage_bp}",
                    "mov rdx, {garbage_dx}",
                    "std",
                    "jmp {start}",
                    odd_sp = in(reg) sp,
                    garbage_bp = in(reg) 0xdead_beef_cafe_babe_usize,
                    garbage_dx = in(reg) 0xbad0_c0de_1234_5678_usize,
                    start = in(reg) start_fn,
                    options(noreturn),
                );
            }

            #[cfg(target_arch = "aarch64")]
            // SAFETY: On AArch64 hardware (`SCTLR_EL1.SA0`), `sp` cannot be dereferenced while
            // `sp % 16 == 8`, whereas `_start` executes `mov x0, sp` and `and sp, x0, #-16`
            // BEFORE any stack memory access!
            unsafe {
                core::arch::asm!(
                    "mov sp, {odd_sp}",
                    "mov x29, {garbage_fp}",
                    "mov x30, {garbage_lr}",
                    "mov x0, {garbage_x0}",
                    "br {start}",
                    odd_sp = in(reg) sp,
                    garbage_fp = in(reg) 0xdead_beef_cafe_babe_usize,
                    garbage_lr = in(reg) 0xfeed_face_1111_2222_usize,
                    garbage_x0 = in(reg) 0xbad0_c0de_1234_5678_usize,
                    start = in(reg) start_fn,
                    options(noreturn),
                );
            }
        }

        let code = wait_exit_code(pid)?;
        if code == 77 { Ok(()) } else { Err(20) }
    }

    fn handle_dirty_reentry(args: ProcessArgs) -> i32 {
        #[repr(C, align(16))]
        struct AlignProbe([u8; 16]);

        let mut probe = AlignProbe(*b"aligned-16-bytes");
        if !(&raw const probe).addr().is_multiple_of(16) {
            return 70;
        }

        #[cfg(target_arch = "x86_64")]
        {
            let flags: u64;

            // SAFETY: Verifies `_start` cleared `DF` (`cld`) and 16-byte `movaps` succeeds.
            unsafe {
                core::arch::asm!(
                    "pushfq",
                    "pop {flags}",
                    "movaps {tmp}, xmmword ptr [{ptr}]",
                    "movaps xmmword ptr [{ptr}], {tmp}",
                    flags = out(reg) flags,
                    ptr = in(reg) &raw mut probe,
                    tmp = out(xmm_reg) _,
                );
            }

            if (flags & (1 << 10)) != 0 {
                return 71;
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            let sp_val: usize;

            // SAFETY: Verifies `_start` aligned `sp` to 16 bytes and 128-bit SIMD load/store succeeds.
            unsafe {
                core::arch::asm!(
                    "mov {sp_out}, sp",
                    "ldr {vtmp:q}, [{ptr}]",
                    "str {vtmp:q}, [{ptr}]",
                    sp_out = out(reg) sp_val,
                    ptr = in(reg) &raw mut probe,
                    vtmp = out(vreg) _,
                    options(nostack, preserves_flags),
                );
            }

            if !sp_val.is_multiple_of(16) {
                return 71;
            }
        }

        if args.argc() != 2 {
            return 72;
        }

        if args.arg(0) != Some(b"dirty_loader") || args.arg(1) != Some(b"--dirty-check") {
            return 73;
        }

        if args.env(b"DIRTY_LOADER") != Some(b"active") {
            return 74;
        }

        if args.page_size() != 4096 {
            return 75;
        }

        77
    }

    /// Spawns `self_path` with `argv = [NULL]` (`argc == 0`)!
    fn test_argc_zero_execve(self_path: *const u8) -> Result<(), i32> {
        let pid = fork_process()?;

        if pid == 0 {
            let empty_argv: [*const u8; 1] = [ptr::null()];
            let envp: [*const u8; 2] = [
                c"CARBYNE_CHILD_MODE=argc_zero".as_ptr().cast::<u8>(),
                ptr::null(),
            ];

            // SAFETY: Valid NUL-terminated path and NULL-terminated `argv`/`envp` arrays.
            let _ = unsafe {
                raw_syscall5(
                    SYS_EXECVE,
                    self_path.addr(),
                    empty_argv.as_ptr().addr(),
                    envp.as_ptr().addr(),
                    0,
                    0,
                )
            };

            carbyne::exit(92);
        }

        let code = wait_exit_code(pid)?;
        if code == 55 { Ok(()) } else { Err(30) }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    /// Installs a `seccomp-bpf` filter rejecting `SYS_exit_group` with `EPERM`, then
    /// `execve`s into child mode that calls `carbyne::exit(42)` — proving fallback to `SYS_exit`!
    fn test_seccomp_exit_group_fallback(self_path: *const u8) -> Result<(), i32> {
        let pid = fork_process()?;

        if pid == 0 {
            // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is safe for the child process.
            let nnp = unsafe { raw_syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };

            if nnp == EINVAL || nnp == ENOSYS {
                carbyne::exit(42);
            }

            if nnp < 0 {
                carbyne::exit(93);
            }

            let filter = [
                // Load `seccomp_data.nr` (offset 0, 32-bit word).
                SockFilter {
                    code: 0x20, // BPF_LD | BPF_W | BPF_ABS
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                // Jump +0 if `nr == SYS_exit_group`, else +1.
                SockFilter {
                    code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
                    jt: 0,
                    jf: 1,
                    k: TARGET_EXIT_GROUP,
                },
                // Reject `SYS_exit_group` with `SECCOMP_RET_ERRNO | EPERM (1)`.
                SockFilter {
                    code: 0x06, // BPF_RET | BPF_K
                    jt: 0,
                    jf: 0,
                    k: 0x0005_0001,
                },
                // Allow all other syscalls (`SECCOMP_RET_ALLOW`).
                SockFilter {
                    code: 0x06, // BPF_RET | BPF_K
                    jt: 0,
                    jf: 0,
                    k: 0x7fff_0000,
                },
            ];

            let prog = SockFprog {
                len: 4,
                filter: filter.as_ptr(),
            };

            // SAFETY: `prog` points to a valid 4-instruction classic BPF program.
            let sc = unsafe {
                raw_syscall5(
                    SYS_PRCTL,
                    PR_SET_SECCOMP,
                    SECCOMP_MODE_FILTER,
                    (&raw const prog).addr(),
                    0,
                    0,
                )
            };

            if sc < 0 && sc != EINVAL && sc != EACCES && sc != ENOSYS {
                carbyne::exit(94);
            }

            let argv: [*const u8; 2] = [c"seccomp_child".as_ptr().cast::<u8>(), ptr::null()];
            let envp: [*const u8; 2] = [
                c"CARBYNE_CHILD_MODE=seccomp_exit".as_ptr().cast::<u8>(),
                ptr::null(),
            ];

            // SAFETY: Valid NUL-terminated path and NULL-terminated `argv`/`envp`.
            let _ = unsafe {
                raw_syscall5(
                    SYS_EXECVE,
                    self_path.addr(),
                    argv.as_ptr().addr(),
                    envp.as_ptr().addr(),
                    0,
                    0,
                )
            };

            carbyne::exit(42);
        }

        let code = wait_exit_code(pid)?;
        if code == 42 { Ok(()) } else { Err(40) }
    }

    #[inline(never)]
    const fn shstk_leaf(x: i32) -> i32 {
        core::hint::black_box(x) + 44
    }

    #[inline(never)]
    const fn shstk_nested(x: i32) -> i32 {
        shstk_leaf(core::hint::black_box(x) * 2)
    }

    /// Activates hardware CET User-Space Shadow Stack (`ARCH_SHSTK_ENABLE` on Linux 6.6+
    /// and CET-capable Intel/AMD CPUs) and verifies nested `call`/`ret` frames + `carbyne::exit`.
    fn test_cet_shadow_stack() -> Result<(), i32> {
        let pid = fork_process()?;

        if pid == 0 {
            #[cfg(target_arch = "x86_64")]
            {
                // Issue `arch_prctl(ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK)` via direct inline `asm!`
                // (never via a non-inlined helper!) because in unoptimized debug builds a helper's
                // `call` happens *before* shadow stack is enabled while its `ret` executes *after*
                // shadow stack is active, triggering an immediate hardware `#CP` fault!
                // SAFETY: Enables hardware shadow stack for this child process (or returns `-EINVAL`
                // / `-EOPNOTSUPP` on kernels or CPUs without user shadow stack support).
                unsafe {
                    core::arch::asm!(
                        "syscall",
                        inlateout("rax") SYS_ARCH_PRCTL => _,
                        in("rdi") ARCH_SHSTK_ENABLE,
                        in("rsi") ARCH_SHSTK_SHSTK,
                        out("rcx") _,
                        out("r11") _,
                        options(nostack),
                    );
                }
            }

            let code = shstk_nested(22);
            carbyne::exit(code);
        }

        let code = wait_exit_code(pid)?;
        if code == 88 { Ok(()) } else { Err(45) }
    }

    /// Verifies that `MemoryMap` places hardware `PROT_NONE` guard pages immediately before and
    /// immediately after the usable region, terminating out-of-bounds accesses with `SIGSEGV`/`SIGBUS`.
    fn test_mmap_guard_pages(args: &ProcessArgs) -> Result<(), i32> {
        const SIGBUS: i32 = 7;
        const SIGSEGV: i32 = 11;

        let mut cfg = MapConfig::for_args(args);
        cfg.guard = GuardPolicy::Pages(1);

        let mut map = MemoryMap::with_config(65_536, cfg).map_err(|_| 60)?;
        let cap = map.capacity();
        let mut arena = map.arena();
        let usable = arena.alloc_zeroed::<u8>(cap).map_err(|_| 61)?;
        let base_ptr = usable.as_mut_ptr();

        // 1. 1-byte underflow into leading `PROT_NONE` guard page must fault immediately.
        let pid_under = fork_process()?;
        if pid_under == 0 {
            // Skip host `systemd-coredump` pipe generation on intentional guard-page `SIGSEGV`.
            // SAFETY: `PR_SET_DUMPABLE = 0` only affects this isolated child before faulting.
            let _ = unsafe { raw_syscall5(SYS_PRCTL, PR_SET_DUMPABLE, 0, 0, 0, 0) };
            let underflow_ptr = base_ptr.wrapping_sub(1);
            // SAFETY: Intentional out-of-bounds read inside isolated child to verify MMU guard trap.
            let _ = unsafe { ptr::read_volatile(underflow_ptr) };
            carbyne::exit(95);
        }

        let sig_under = wait_term_signal(pid_under)?;
        if sig_under != SIGSEGV && sig_under != SIGBUS {
            return Err(62);
        }

        // 2. 1-byte overflow into trailing `PROT_NONE` guard page must fault immediately.
        let pid_over = fork_process()?;
        if pid_over == 0 {
            // SAFETY: `PR_SET_DUMPABLE = 0` only affects this isolated child before faulting.
            let _ = unsafe { raw_syscall5(SYS_PRCTL, PR_SET_DUMPABLE, 0, 0, 0, 0) };
            let overflow_ptr = base_ptr.wrapping_add(cap);
            // SAFETY: Intentional out-of-bounds write inside isolated child to verify MMU guard trap.
            unsafe {
                ptr::write_volatile(overflow_ptr, 0xff);
            }

            carbyne::exit(96);
        }

        let sig_over = wait_term_signal(pid_over)?;
        if sig_over != SIGSEGV && sig_over != SIGBUS {
            return Err(63);
        }

        // 3. Place strings and slices ending at `usable[cap - 1]` right before the trailing
        //    `PROT_NONE` guard page to verify vectorized routines never over-read a page boundary.
        for b in usable.iter_mut() {
            *b = b'Z';
        }

        for len in 0..=140usize {
            let start = cap - 1 - len;
            usable[cap - 1] = 0;
            let cstr = core::ffi::CStr::from_bytes_until_nul(&usable[start..]).map_err(|_| 64)?;
            if carbyne::mem::c_str_len(cstr) != len {
                return Err(65);
            }

            usable[cap - 1] = b'Z';

            if len > 0 {
                let tail_a = &usable[cap - len..cap];
                let head_b = &usable[..len];
                if carbyne::mem::compare(tail_a, head_b) != 0 {
                    return Err(66);
                }

                usable[cap - 1] = b'z';
                if carbyne::mem::compare(&usable[cap - len..cap], &usable[..len]) <= 0 {
                    return Err(67);
                }

                usable[cap - 1] = b'Z';
            }
        }

        carbyne::mem::fill(&mut usable[cap - 33..cap], 0x3c);
        if !carbyne::mem::copy_within(usable, cap - 65, cap - 33, 33) {
            return Err(68);
        }

        if !carbyne::mem::copy_within(usable, 0, 1, 65) {
            return Err(69);
        }

        // Verify reverse SIMD byte scan (`rfind_byte`) never crosses lower or upper PROT_NONE guard pages.
        usable.fill(b'a');
        for &len in &[1usize, 15, 16, 17, 31, 32, 63, 64, 65] {
            if carbyne::mem::rfind_byte(&usable[..len], b'/').is_some() {
                return Err(70);
            }

            let tail_start = usable.len() - len;
            if carbyne::mem::rfind_byte(&usable[tail_start..], b'/').is_some() {
                return Err(70);
            }
        }

        map.unmap().map_err(|_| 69)?;
        Ok(())
    }

    /// Verifies `OpenHow` / `OpenFlags` (`O_DIRECTORY` arch-specific ABI bits + `RESOLVE_BENEATH`)
    /// against live `SYS_OPENAT2`.
    fn test_openat2_kernel_abi() -> Result<(), i32> {
        let root_how = OpenHow::open_dir()
            .with_resolve(ResolveFlags::NONE)
            .map_err(|_| 83)?;
        let root_path = FilePath::from_cstr(c"/");
        let root_fd = carbyne::os::fs::open_at(
            None,
            root_path.as_cstr(),
            root_how.open_flags().to_os(),
            root_how.resolve_flags().to_os(),
            root_how.file_mode().bits(),
        )
        .map_err(|_| 84)?;

        let beneath_how = OpenHow::open_dir();
        let cur_path = FilePath::from_cstr(c".");
        let Ok(cur_fd) = carbyne::os::fs::open_at(
            Some(root_fd),
            cur_path.as_cstr(),
            beneath_how.open_flags().to_os(),
            beneath_how.resolve_flags().to_os(),
            beneath_how.file_mode().bits(),
        ) else {
            let _ = carbyne::os::fs::close(root_fd);
            return Err(85);
        };

        let _ = carbyne::os::fs::close(cur_fd);

        // Escape attempts (`".."` and `"/."`) under `RESOLVE_BENEATH` must fail with `NotCapable`.
        for escape in [FilePath::from_cstr(c".."), FilePath::from_cstr(c"/.")] {
            let esc_res = carbyne::os::fs::open_at(
                Some(root_fd),
                escape.as_cstr(),
                beneath_how.open_flags().to_os(),
                beneath_how.resolve_flags().to_os(),
                beneath_how.file_mode().bits(),
            );

            if !esc_res.is_err_and(|e| e.kind() == ErrorKind::NotCapable) {
                if let Ok(fd) = esc_res {
                    let _ = carbyne::os::fs::close(fd);
                }

                let _ = carbyne::os::fs::close(root_fd);
                return Err(86);
            }
        }

        let _ = carbyne::os::fs::close(root_fd);
        Ok(())
    }

    /// Verifies `SockAddrStorage` against live `socket` + `bind` + `getsockname` for IPv4 and IPv6.
    fn test_sockaddr_kernel_abi() -> Result<(), i32> {
        // Live AF_INET (`2`) UDP (`2`) bind(`0.0.0.0:0`) + `getsockname` ABI check.
        match carbyne::os::linux::socket_raw(2, 2 | 0o200_0000, 0) {
            Ok(s4) => {
                let (st4, len4) =
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).to_storage();
                let b4 = carbyne::os::linux::bind_raw(s4, &st4.as_bytes()[..len4 as usize]);
                let mut out4 = SockAddrStorage::zeroed();
                let g4 = carbyne::os::linux::getsockname_raw(s4, out4.as_mut_bytes());
                let _ = carbyne::os::fs::close(s4);
                if b4.is_err() {
                    return Err(87);
                }

                let out4_len = g4.map_err(|_| 87)?;
                let parsed4 = SocketAddr::from_storage(&out4, out4_len).map_err(|_| 88)?;
                if parsed4.ip() != IpAddr::V4(Ipv4Addr::UNSPECIFIED) || parsed4.port() == 0 {
                    return Err(88);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Unsupported | ErrorKind::PermissionDenied
                ) => {}
            Err(_) => return Err(87),
        }

        // Live AF_INET6 (`10`) UDP (`2`) bind(`[::]:0`) + `getsockname` ABI check.
        match carbyne::os::linux::socket_raw(10, 2 | 0o200_0000, 0) {
            Ok(s6) => {
                let (st6, len6) =
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)).to_storage();
                let b6 = carbyne::os::linux::bind_raw(s6, &st6.as_bytes()[..len6 as usize]);
                let mut out6 = SockAddrStorage::zeroed();
                let g6 = carbyne::os::linux::getsockname_raw(s6, out6.as_mut_bytes());
                let _ = carbyne::os::fs::close(s6);
                if b6.is_err() {
                    return Err(89);
                }

                let out6_len = g6.map_err(|_| 89)?;
                let parsed6 = SocketAddr::from_storage(&out6, out6_len).map_err(|_| 90)?;
                if parsed6.ip() != IpAddr::V6(Ipv6Addr::UNSPECIFIED) || parsed6.port() == 0 {
                    return Err(90);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Unsupported | ErrorKind::PermissionDenied
                ) => {}
            Err(_) => return Err(89),
        }

        Ok(())
    }

    /// On AArch64 targets compiled with `+sve`, verifies that syscall wrappers preserve live SVE
    /// registers across Linux `el0_svc` (`svc #0`), which zeroes `z0..z31[VL-1:128]` and `p0..p15`.
    #[cfg(all(target_arch = "aarch64", target_feature = "sve"))]
    #[inline(never)]
    fn test_aarch64_sve_syscall_preservation() -> Result<(), i32> {
        let mut a = core::hint::black_box([0x5a_u64; 128]);
        let delta = core::hint::black_box(0x0a_u64);
        for slot in &mut a {
            *slot = slot.wrapping_add(delta);
        }

        let t = core::hint::black_box(carbyne::monotonic_nanos().map_err(|_| 80)?);
        let _ = core::hint::black_box(carbyne::page_fault_counts().map_err(|_| 81)?);

        let zero = t & 0;
        for slot in &mut a {
            *slot = slot.wrapping_add(delta + zero);
        }

        let final_arr = core::hint::black_box(a);
        if final_arr.iter().all(|&v| v == 0x6e) {
            Ok(())
        } else {
            Err(82)
        }
    }

    fn resolve_self_cstr(args: ProcessArgs, scratch: &mut [u8; 512]) -> *const u8 {
        if let Some(exec_bytes) = args.executable_path()
            && !exec_bytes.is_empty()
            && exec_bytes.len() + 1 < scratch.len()
        {
            scratch[..exec_bytes.len()].copy_from_slice(exec_bytes);
            scratch[exec_bytes.len()] = 0;
            return scratch.as_ptr();
        }

        c"/proc/self/exe".as_ptr().cast::<u8>()
    }

    fn main(args: ProcessArgs) -> i32 {
        if IN_DIRTY_REENTRY.load(Ordering::SeqCst) {
            return handle_dirty_reentry(args);
        }

        if let Some(mode) = args.env(b"CARBYNE_CHILD_MODE") {
            if mode == b"argc_zero" {
                if args.argc() <= 1
                    && args.page_size() >= 4096
                    && aux_value(&args.start_info(), AuxKey::ENTRY).is_some()
                {
                    return 55;
                }

                return 56;
            }

            if mode == b"seccomp_exit" {
                return 42;
            }
        }

        let mut path_buf = [0u8; 512];
        let self_cstr = resolve_self_cstr(args, &mut path_buf);

        if let Err(code) = test_dirty_loader_jump() {
            return code;
        }

        if let Err(code) = test_argc_zero_execve(self_cstr) {
            return code;
        }

        if let Err(code) = test_seccomp_exit_group_fallback(self_cstr) {
            return code;
        }

        if let Err(code) = test_cet_shadow_stack() {
            return code;
        }

        if let Err(code) = test_mmap_guard_pages(&args) {
            return code;
        }

        if let Err(code) = test_openat2_kernel_abi() {
            return code;
        }

        if let Err(code) = test_sockaddr_kernel_abi() {
            return code;
        }

        #[cfg(all(target_arch = "aarch64", target_feature = "sve"))]
        if let Err(code) = test_aarch64_sve_syscall_preservation() {
            return code;
        }

        let _ = carbyne::write_stdout_all(b"kernel_edge_runner ok\n");
        0
    }
}
