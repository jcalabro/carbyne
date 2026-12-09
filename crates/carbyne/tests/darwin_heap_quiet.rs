#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

//! Darwin `libmalloc` heap-quiet audit gate (E19, §5).
//!
//! Installs `libSystem`'s `malloc_logger` callback and verifies that zero `libSystem` heap
//! allocations occur across `os::{time,entropy,cpu,mem,topology,fs,wait,thread}`,
//! `carbyne-runtime` threads/stacks, `carbyne-crypto`, and `carbyne-sim` steady-state execution.

use carbyne::ProcessArgs;

carbyne::entry!(main);

#[cfg(all(target_vendor = "apple", not(miri)))]
mod darwin_audit {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use carbyne::alloc::{MapConfig, MemoryMap};
    use carbyne::crypto::{
        Aes256Gcm, Ed25519SigningKey, MlKem768, X25519SecretKey, blake3, sha256,
    };
    use carbyne::os::{self, fs, mem, time, topology, wait};
    use carbyne::rand::{Rng, Seed};
    use carbyne::runtime::thread::{DEFAULT_THREAD_STACK_BYTES, ThreadConfig, ThreadStack, spawn};
    use carbyne::sim::{SimConfig, SimEngine};
    use carbyne::time::Instant;
    use carbyne::{ProcessArgs, invariant, invariant_eq};

    type MallocLoggerFn = unsafe extern "C" fn(u32, usize, usize, usize, usize, u32);

    #[allow(unsafe_code)]
    #[link(name = "System", kind = "dylib")]
    unsafe extern "C" {
        static mut malloc_logger: Option<MallocLoggerFn>;
    }

    static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
    static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
    static PING: AtomicU32 = AtomicU32::new(0);
    static PONG: AtomicU32 = AtomicU32::new(0);

    // `MALLOC_LOG_TYPE_ALLOCATE` = 2 in Apple `libmalloc` (`malloc_logger`).
    #[allow(unsafe_code)]
    unsafe extern "C" fn count_allocs(
        ty: u32,
        _arg1: usize,
        arg2: usize,
        _arg3: usize,
        _result: usize,
        _skip: u32,
    ) {
        if (ty & 2) != 0 {
            let _ = ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            let _ = ALLOC_BYTES.fetch_add(arg2 as u64, Ordering::Relaxed);
        }
    }

    fn reset_counts() {
        ALLOC_CALLS.store(0, Ordering::SeqCst);
        ALLOC_BYTES.store(0, Ordering::SeqCst);
    }

    fn assert_zero_allocs(phase: &[u8]) {
        let calls = ALLOC_CALLS.load(Ordering::SeqCst);
        if calls != 0 {
            let _ = carbyne::write_stderr_all(b"HEAP-QUIET VIOLATION in phase: ");
            let _ = carbyne::write_stderr_all(phase);
            let _ = carbyne::write_stderr_all(b"\n");
            invariant_eq!(calls, 0);
        }
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        // One-time process attach/init before arming strict steady-state zero-alloc gate.
        os::embed::attach().expect("embed attach");
        let _ = os::cpu::features();

        // SAFETY: Single-threaded setup before spawning worker threads; `count_allocs` only
        // performs relaxed atomic increments.
        #[allow(unsafe_code)]
        unsafe {
            malloc_logger = Some(count_allocs);
        }

        // 1. Clocks, entropy, CPU features, topology, and virtual memory.
        reset_counts();
        for _ in 0..32 {
            let _ = time::now_nanos(time::ClockId::Monotonic).expect("monotonic");
            let _ = time::now_nanos(time::ClockId::Boot).expect("boot");
            let _ = time::now_nanos(time::ClockId::Wall).expect("wall");
        }
        let mut ent = [0u8; 512];
        os::entropy::fill(&mut ent).expect("entropy");
        let _ = os::cpu::features();
        let topo = topology::discover(topology::TopologyConfig::physical_cores_only());
        invariant!(topo.num_shards() >= 1);
        let page = args.page_size();
        let region = mem::reserve(page * 4, mem::MemProt::READ_WRITE).expect("reserve");
        // SAFETY: `region` is a valid 4-page mapping.
        #[allow(unsafe_code)]
        unsafe {
            mem::protect(region, page, mem::MemProt::NONE).expect("mprotect");
        }
        // SAFETY: `region` was reserved for `page * 4` bytes and is not referenced again.
        #[allow(unsafe_code)]
        unsafe {
            mem::unmap(region, page * 4).expect("unmap");
        }
        let _ = mem::page_fault_counts().expect("rusage");
        assert_zero_allocs(b"os::{time,entropy,cpu,topology,mem}");

        // 2. Confined filesystem operations (`openat`, `O_RESOLVE_BENEATH`, `fstat`, `unlinkat`).
        reset_counts();
        let tmp_dir = fs::open_at(
            None,
            c"/tmp",
            fs::OpenFlags::READ
                .union(fs::OpenFlags::DIRECTORY)
                .union(fs::OpenFlags::CLOEXEC),
            fs::ResolveMode::NONE,
            0,
        )
        .expect("open /tmp dir");
        let leaf = fs::LeafName::from_cstr(c"carbyne_heap_quiet_probe.tmp").expect("leaf");
        let _ = fs::unlink_at(Some(tmp_dir), leaf, fs::UnlinkFlags::NONE);
        let fd = fs::open_at(
            Some(tmp_dir),
            leaf.as_cstr(),
            fs::OpenFlags::READ_WRITE
                .union(fs::OpenFlags::CREATE)
                .union(fs::OpenFlags::TRUNCATE)
                .union(fs::OpenFlags::CLOEXEC),
            fs::ResolveMode::BENEATH,
            0o600,
        )
        .expect("open_at");
        let written = fs::write(fd, b"carbyne-heap-quiet").expect("write");
        invariant_eq!(written, 18);
        let st = fs::fstat(fd).expect("fstat");
        invariant_eq!(st.size, 18);
        let st2 = fs::stat_at(Some(tmp_dir), leaf).expect("stat_at");
        invariant_eq!(st2.size, 18);
        fs::close(fd).expect("close");
        fs::unlink_at(Some(tmp_dir), leaf, fs::UnlinkFlags::NONE).expect("unlink");
        fs::close(tmp_dir).expect("close dir");
        assert_zero_allocs(b"os::fs");

        // 3. Hardware threads on caller stacks + `os::wait` round-trip.
        reset_counts();
        let stack = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page).expect("thread stack");
        PING.store(0, Ordering::SeqCst);
        PONG.store(0, Ordering::SeqCst);

        let handle = spawn(stack, ThreadConfig::new(), || {
            while PING.load(Ordering::Acquire) == 0 {
                let _ = wait::wait_on_u32(&PING, 0, Some(5_000_000));
            }
            PONG.store(1, Ordering::Release);
            let _ = wait::wake_one(&PONG);
        })
        .map_err(|(e, _, _)| e)
        .expect("spawn");

        PING.store(1, Ordering::Release);
        let _ = wait::wake_one(&PING);
        while PONG.load(Ordering::Acquire) == 0 {
            let _ = wait::wait_on_u32(&PONG, 0, Some(5_000_000));
        }
        handle.join().expect("join");
        assert_zero_allocs(b"os::thread + os::wait");

        // 4. Cryptography with hardware `PSTATE.DIT` active.
        reset_counts();
        let mut rng = Rng::from_seed(Seed::from_u64(0xC0FF_EE01));
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let gcm = Aes256Gcm::new(&key);
        let mut buf = [0x42u8; 128];
        let tag = gcm
            .encrypt_in_place_detached(&[1u8; 12], b"aad", &mut buf)
            .expect("gcm enc");
        gcm.decrypt_in_place_detached(&[1u8; 12], b"aad", &mut buf, &tag)
            .expect("gcm dec");
        let _ = sha256(&buf);
        let _ = blake3(&buf);
        let sk_x = X25519SecretKey::generate(&mut rng);
        let pk_x = sk_x.public_key();
        let _ = sk_x.diffie_hellman(&pk_x).expect("x25519");
        let sk_ed = Ed25519SigningKey::generate(&mut rng);
        let sig = sk_ed.sign(b"heap-quiet");
        sk_ed
            .verifying_key()
            .verify(b"heap-quiet", &sig)
            .expect("ed25519");
        let (dk, ek) = MlKem768::generate(&mut rng);
        let (ct, ss1) = ek.encapsulate(&mut rng);
        let ss2 = dk.decapsulate(&ct);
        invariant_eq!(ss1.as_bytes(), ss2.as_bytes());
        assert_zero_allocs(b"carbyne-crypto");

        // 5. Deterministic simulation engine (`SimEngine`).
        reset_counts();
        let mut sim_map = MemoryMap::with_config(4 * 1024 * 1024, MapConfig::for_page_size(page))
            .expect("sim map");
        let mut sim_arena = sim_map.arena();
        let mut sim = SimEngine::new_in(
            &mut sim_arena,
            SimConfig::new(Seed::from_u64(0x1234_5678), 2, 1),
        )
        .expect("sim");
        let _ = sim.run_until(Instant::from_nanos(1_000_000), 1_000);
        assert_zero_allocs(b"carbyne-sim");

        // SAFETY: Clear global hook before exit.
        #[allow(unsafe_code)]
        unsafe {
            malloc_logger = None;
        }

        let _ = carbyne::write_stdout_all(b"darwin_heap_quiet ok (0 libSystem malloc calls)\n");
        0
    }
}

fn main(args: ProcessArgs) -> i32 {
    #[cfg(all(target_vendor = "apple", not(miri)))]
    {
        darwin_audit::run(args)
    }

    #[cfg(not(all(target_vendor = "apple", not(miri))))]
    {
        let _ = args;
        let _ = carbyne::write_stdout_all(b"darwin_heap_quiet skipped\n");
        0
    }
}
