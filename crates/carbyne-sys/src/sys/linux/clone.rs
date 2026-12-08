//! Freestanding Linux `clone3(2)` thread & subprocess spawning, `gettid(2)`, and async signal masking.
//!
//! Uses zero `libc` / `libpthread` and pairs `CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID` with
//! naked assembly child trampolines (`x86_64` & `aarch64`) for race-free stack reclamation across
//! Linux `5.5` through `7.3+`.

#[cfg(not(miri))]
use core::ptr::{self, NonNull};
#[cfg(not(miri))]
use core::sync::atomic::Ordering;

#[cfg(not(miri))]
use super::arch::{self, Arg};
#[cfg(not(miri))]
use super::futex::FutexWord;
use crate::Errno;

/// Linux `clone3` `struct clone_args` version sizes (`include/uapi/linux/sched.h`).
pub const CLONE_ARGS_SIZE_VER0: usize = 64;

pub const CLONE_ARGS_SIZE_VER1: usize = 80;
pub const CLONE_ARGS_SIZE_VER2: usize = 88;

/// Kernel `CLONE_*` bitflags (`include/uapi/linux/sched.h`).
pub const CLONE_VM: u64 = 0x0000_0100;

pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_PIDFD: u64 = 0x0000_1000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;

/// Standard shared-address-space OS thread flags for `carbyne::thread` (`exit_signal == 0`).
pub const THREAD_CLONE_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID;

/// Non-zero sentinel stored in `tid_futex` before `clone3` so `tid_futex.load() == 0` strictly
/// indicates kernel `mm_release()` completion.
pub const TID_STARTING_SENTINEL: u32 = u32::MAX;

#[cfg(not(miri))]
const SIG_BLOCK: usize = 0;

#[cfg(not(miri))]
const SIG_SETMASK: usize = 2;

#[cfg(not(miri))]
const KERNEL_SIGSET_BYTES: usize = 8;

/// POSIX/Linux signal numbers (`1..=64`) kept unblocked during [`mask_async_signals`] so hardware
/// faults (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGSYS`, `SIGABRT`) and debuggers (`SIGTRAP`,
/// `SIGSTOP`, `SIGKILL`) always trap immediately rather than spinning or being suppressed.
const UNBLOCKED_FAULT_SIGNALS: &[u32] = &[
    4,  // SIGILL
    5,  // SIGTRAP
    6,  // SIGABRT
    7,  // SIGBUS
    8,  // SIGFPE
    9,  // SIGKILL
    11, // SIGSEGV
    19, // SIGSTOP
    31, // SIGSYS
];

/// 64-bit Linux `kernel_sigset_t` bitmask covering signals `1..=64`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigSet {
    bits: u64,
}

const _: () = {
    assert!(size_of::<SigSet>() == 8);
    assert!(align_of::<SigSet>() == 8);
};

impl SigSet {
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Signal mask blocking every asynchronous POSIX & real-time signal while keeping synchronous
    /// hardware fault and debugger signals unblocked.
    #[must_use]
    pub const fn all_async_signals() -> Self {
        let mut bits = u64::MAX;
        let mut rem = UNBLOCKED_FAULT_SIGNALS;
        while let Some((&sig, tail)) = rem.split_first() {
            if sig >= 1 && sig <= 64 {
                bits &= !(1u64 << (sig - 1));
            }

            rem = tail;
        }

        Self { bits }
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, signo: u32) -> bool {
        if signo == 0 || signo > 64 {
            return false;
        }

        (self.bits & (1u64 << (signo - 1))) != 0
    }

    #[inline]
    pub const fn insert(&mut self, signo: u32) {
        if signo >= 1 && signo <= 64 {
            self.bits |= 1u64 << (signo - 1);
        }
    }

    #[inline]
    pub const fn remove(&mut self, signo: u32) {
        if signo >= 1 && signo <= 64 {
            self.bits &= !(1u64 << (signo - 1));
        }
    }

    #[must_use]
    #[inline]
    pub const fn raw_bits(self) -> u64 {
        self.bits
    }
}

/// Linux UAPI `struct clone_args` (`88` bytes, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, Default)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

const _: () = {
    assert!(size_of::<CloneArgs>() == CLONE_ARGS_SIZE_VER2);
    assert!(align_of::<CloneArgs>() == 8);
    assert!(core::mem::offset_of!(CloneArgs, tls) + 8 == CLONE_ARGS_SIZE_VER0);
    assert!(core::mem::offset_of!(CloneArgs, set_tid_size) + 8 == CLONE_ARGS_SIZE_VER1);
    assert!(core::mem::offset_of!(CloneArgs, cgroup) + 8 == CLONE_ARGS_SIZE_VER2);
};

/// Raw C-ABI entrypoint signature invoked on a newly spawned `clone3` thread.
pub type RawThreadEntryFn = extern "C" fn(*mut u8) -> i32;

/// Blocks all asynchronous signals on the calling thread while leaving synchronous fault signals
/// unblocked, returning the caller's previous [`SigSet`].
///
/// Spawned `clone3` children inherit the calling thread's signal mask automatically.
#[allow(unsafe_code)]
pub fn mask_async_signals() -> Result<SigSet, Errno> {
    #[cfg(not(miri))]
    {
        let mask = SigSet::all_async_signals();
        let mut prev = SigSet::empty();
        // SAFETY: `mask` and `prev` are valid 8-byte `kernel_sigset_t` buffers on stack.
        let ret = unsafe {
            arch::syscall4(
                arch::SYS_RT_SIGPROCMASK,
                Arg::int(SIG_BLOCK),
                Arg::ptr(&raw const mask),
                Arg::mut_ptr(&raw mut prev),
                Arg::int(KERNEL_SIGSET_BYTES),
            )
        };

        let _ = super::decode(ret)?;
        Ok(prev)
    }

    #[cfg(miri)]
    {
        Ok(SigSet::empty())
    }
}

/// Restores a previously saved thread [`SigSet`] (`SIG_SETMASK`).
#[allow(unsafe_code)]
pub fn restore_sigmask(mask: SigSet) -> Result<(), Errno> {
    #[cfg(not(miri))]
    {
        // SAFETY: `mask` is a valid 8-byte `kernel_sigset_t` on stack.
        let ret = unsafe {
            arch::syscall4(
                arch::SYS_RT_SIGPROCMASK,
                Arg::int(SIG_SETMASK),
                Arg::ptr(&raw const mask),
                Arg::mut_ptr(ptr::null_mut::<u8>()),
                Arg::int(KERNEL_SIGSET_BYTES),
            )
        };

        let _ = super::decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        let _ = mask;
        Ok(())
    }
}

/// Returns the kernel thread ID (`TID`) of the calling thread via `SYS_GETTID`.
#[must_use]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn current_tid() -> u32 {
    #[cfg(not(miri))]
    {
        // SAFETY: `SYS_GETTID` takes zero arguments and always succeeds.
        let ret = unsafe { arch::syscall0(arch::SYS_GETTID) };
        ret.cast_unsigned() as u32
    }

    #[cfg(miri)]
    {
        1
    }
}

/// Spawns an OS thread via `clone3(2)` on `[stack_base .. stack_base + stack_len]`.
///
/// Places `[entry_fn, arg]` in the top 16 bytes of the stack (`stack_top - 16`) so the child's
/// naked assembly trampoline enters `entry_fn(arg)` with strict 16-byte ABI stack alignment and
/// terminates via per-thread `SYS_EXIT`, clearing `tid_futex` to `0` inside kernel `mm_release()`.
///
/// # Safety
///
/// - `[stack_base .. stack_base + stack_len]` must be an exclusively owned, writable, 16-byte
///   aligned stack region (`stack_len >= 4096`) that remains mapped until `tid_futex` reaches `0`.
/// - `tid_futex` must remain valid at a stable address until kernel `CLONE_CHILD_CLEARTID` clears
///   it to `0` (or `spawn_clone3_thread` returns `Err`).
/// - `arg` must be valid for `entry_fn` across threads.
#[cfg(not(miri))]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_ptr_alignment
)]
pub unsafe fn spawn_clone3_thread(
    stack_base: NonNull<u8>,
    stack_len: usize,
    tid_futex: &FutexWord,
    entry_fn: RawThreadEntryFn,
    arg: *mut u8,
) -> Result<u32, Errno> {
    if stack_len < 4096 || (stack_base.as_ptr().addr() & 15) != 0 || (stack_len & 15) != 0 {
        return Err(Errno::EINVAL);
    }

    let child_sp_offset = stack_len - 16;
    // SAFETY: `child_sp_offset + 16 == stack_len` inside caller's exclusively owned stack mapping,
    // and both `stack_base` and `child_sp_offset` are 16-byte aligned (`usize`-aligned).
    let bootstrap_frame =
        unsafe { stack_base.as_ptr().add(child_sp_offset) }.cast::<[*mut u8; 2]>();

    // Write `[entry_fn, arg]` at `[stack_top - 16, stack_top - 8]`, preserving `arg` provenance.
    let fn_word = ptr::without_provenance_mut::<u8>(entry_fn as usize);
    // SAFETY: `bootstrap_frame` is valid and 16-byte aligned for `[fn_word, arg]`.
    unsafe {
        ptr::write(bootstrap_frame, [fn_word, arg]);
    }

    tid_futex.store(TID_STARTING_SENTINEL, Ordering::Release);
    let tid_addr = ptr::from_ref(tid_futex.as_atomic()).addr() as u64;

    let cl_args = CloneArgs {
        flags: THREAD_CLONE_FLAGS,
        pidfd: 0,
        child_tid: tid_addr,
        parent_tid: tid_addr,
        exit_signal: 0,
        stack: stack_base.as_ptr().addr() as u64,
        stack_size: child_sp_offset as u64,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };

    // SAFETY: `cl_args` (`VER0 = 64` bytes) and the prepared child stack satisfy `__carbyne_clone3_spawn`.
    let ret = unsafe {
        arch::__carbyne_clone3_spawn((&raw const cl_args).cast::<u8>(), CLONE_ARGS_SIZE_VER0)
    };

    let final_ret = if matches!(super::decode(ret), Err(Errno::ENOSYS | Errno::EPERM)) {
        let flags_usize = usize::try_from(THREAD_CLONE_FLAGS).unwrap_or(0);
        let tid_mut_ptr = ptr::from_ref(tid_futex.as_atomic())
            .cast_mut()
            .cast::<u32>();
        // SAFETY: `bootstrap_frame` (`stack_top - 16`) is untouched when `clone3` returned `ENOSYS`
        // or seccomp `EPERM` (e.g. legacy Docker container profiles), and `tid_mut_ptr` is valid.
        unsafe {
            arch::__carbyne_clone_fallback(flags_usize, bootstrap_frame.cast::<u8>(), tid_mut_ptr)
        }
    } else {
        ret
    };

    match super::decode(final_ret) {
        Ok(tid) => Ok(tid as u32),
        Err(err) => {
            tid_futex.store(0, Ordering::Release);
            Err(err)
        }
    }
}

/// Outcome of an isolated child subprocess created via [`run_in_child_process`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExitStatus {
    /// Child exited normally via `_exit(code)`.
    Exited(i32),

    /// Child was terminated by fatal signal `signo` (e.g. `SIGSEGV = 11` on guard-page overflow).
    Signaled(i32),
}

/// Forks an isolated child process via `clone3(flags = 0, exit_signal = SIGCHLD)`, runs `child_fn`
/// inside it (terminating with `sys::exit`), and waits via `waitid(P_PID)` for its exit status or
/// fatal signal.
///
/// Used by hardware isolation suites to prove that `PROT_NONE` guard-page stack overflows trap
/// deterministically with `SIGSEGV` (`11`).
#[allow(unsafe_code)]
pub fn run_in_child_process<F>(child_fn: F) -> Result<ChildExitStatus, Errno>
where
    F: FnOnce() -> i32,
{
    #[cfg(not(miri))]
    {
        const SIGCHLD: u64 = 17;
        const P_PID: usize = 1;
        const WEXITED: usize = 4;
        const CLD_EXITED: i32 = 1;
        const CLD_KILLED: i32 = 2;
        const CLD_DUMPED: i32 = 3;

        #[repr(C, align(8))]
        struct SigInfoBuf([u8; 128]);

        let cl_args = CloneArgs {
            flags: 0,
            exit_signal: SIGCHLD,
            ..CloneArgs::default()
        };

        // SAFETY: `flags == 0` (no `CLONE_VM`) gives the child process an independent COW copy
        // of the calling thread's stack, so inline `asm!` returns safely in both parent and child.
        let ret = unsafe {
            arch::syscall2(
                arch::SYS_CLONE3,
                Arg::ptr(&raw const cl_args),
                Arg::int(CLONE_ARGS_SIZE_VER0),
            )
        };

        let pid = super::decode(ret)?;
        if pid == 0 {
            let code = child_fn();
            super::exit_group(code);
        }

        let mut siginfo = SigInfoBuf([0u8; 128]);
        loop {
            // SAFETY: `siginfo` is a 128-byte, 8-byte aligned writable `siginfo_t` buffer.
            let w_ret = unsafe {
                arch::syscall5(
                    arch::SYS_WAITID,
                    Arg::int(P_PID),
                    Arg::int(pid),
                    Arg::mut_ptr(siginfo.0.as_mut_ptr()),
                    Arg::int(WEXITED),
                    Arg::mut_ptr(ptr::null_mut::<u8>()),
                )
            };

            match super::decode(w_ret) {
                Ok(_) => break,
                Err(Errno::EINTR) => {}
                Err(err) => return Err(err),
            }
        }

        let si_code =
            i32::from_ne_bytes([siginfo.0[8], siginfo.0[9], siginfo.0[10], siginfo.0[11]]);
        let si_status =
            i32::from_ne_bytes([siginfo.0[24], siginfo.0[25], siginfo.0[26], siginfo.0[27]]);

        if si_code == CLD_EXITED {
            Ok(ChildExitStatus::Exited(si_status))
        } else if si_code == CLD_KILLED || si_code == CLD_DUMPED {
            Ok(ChildExitStatus::Signaled(si_status))
        } else {
            Err(Errno::EPROTO)
        }
    }

    #[cfg(miri)]
    {
        let _ = child_fn;
        Err(Errno::ENOSYS)
    }
}

/// Miri-only OS thread spawn shim encapsulating Miri's `extern "Rust"` intrinsic.
///
/// # Safety
///
/// `arg` must be valid to send to and dereference on the spawned thread running `entry`.
#[cfg(miri)]
#[doc(hidden)]
#[allow(unsafe_code)]
pub unsafe fn miri_spawn_thread(entry: extern "Rust" fn(*mut u8), arg: *mut u8) -> usize {
    unsafe extern "Rust" {
        fn miri_thread_spawn(f: extern "Rust" fn(*mut u8), arg: *mut u8) -> usize;
    }

    // SAFETY: Caller guarantees `arg` is valid for `entry` on the spawned thread.
    unsafe { miri_thread_spawn(entry, arg) }
}

/// Miri-only OS thread join shim encapsulating Miri's `extern "Rust"` intrinsic.
///
/// # Safety
///
/// `native_id` must be a live unjoined thread handle returned by [`miri_spawn_thread`].
#[cfg(miri)]
#[doc(hidden)]
#[allow(unsafe_code)]
pub unsafe fn miri_join_thread(native_id: usize) -> bool {
    unsafe extern "Rust" {
        fn miri_thread_join(id: usize) -> bool;
    }

    // SAFETY: Caller guarantees `native_id` is a live unjoined Miri thread ID.
    unsafe { miri_thread_join(native_id) }
}

/// Miri-only cooperative thread yield shim.
#[cfg(miri)]
#[doc(hidden)]
#[allow(unsafe_code)]
pub fn miri_yield_thread() {
    unsafe extern "C" {
        fn sched_yield() -> i32;
    }

    // SAFETY: Cooperative yield into Miri's thread scheduler.
    let _ = unsafe { sched_yield() };
}
