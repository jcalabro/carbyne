#![no_std]
#![no_main]

use core::borrow::{Borrow, BorrowMut};
use core::cell::{Cell, UnsafeCell};
use core::cmp::Ordering as CmpOrdering;
use core::fmt::Write;
use core::hash::{Hash, Hasher};
use core::mem::MaybeUninit;
use core::num::{Saturating, Wrapping};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use carbyne_alloc::{
    Align, AllocError, GuardPolicy, HugePagePolicy, Lease, MapConfig, MapError, MemoryMap,
    PrefaultPolicy,
};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZeroSizedPlain;

#[repr(align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZeroSizedAligned64;

#[repr(align(4096))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZeroSizedAligned4K;

#[derive(Debug)]
struct DropZst<'a>(&'a Cell<usize>);

impl Drop for DropZst<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[derive(Debug)]
struct DropRecord<'a> {
    counter: &'a Cell<usize>,
    tag: u64,
}

impl Drop for DropRecord<'_> {
    fn drop(&mut self) {
        self.counter.set(self.counter.get() + 1);
    }
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheLineBlock([u64; 8]);

#[repr(C, align(4096))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageBlock([u8; 4096]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OddPadded {
    a: u64,
    b: u8,
    c: u32,
}

fn test_config_and_map_errors(args: &ProcessArgs) -> Result<(), i32> {
    check(Align::new(0).is_none(), 10)?;
    check(Align::new(3).is_none(), 11)?;
    check(Align::new(usize::MAX).is_none(), 12)?;
    check(Align::new(64) == Some(Align::CACHE_LINE), 13)?;

    check(
        MemoryMap::new(0, args).err() == Some(MapError::InvalidSize),
        14,
    )?;

    check(
        MemoryMap::new(usize::MAX, args).err() == Some(MapError::InvalidSize),
        15,
    )?;

    let mut bad_page = MapConfig::for_args(args);
    bad_page.page_size = 2048;
    check(
        MemoryMap::with_config(4096, bad_page).err() == Some(MapError::InvalidPageSize),
        16,
    )?;

    bad_page.page_size = 6144;
    check(
        MemoryMap::with_config(4096, bad_page).err() == Some(MapError::InvalidPageSize),
        17,
    )?;

    #[cfg(target_os = "linux")]
    {
        use carbyne_sys::os::linux::HugePageSize;

        let mut bad_huge = MapConfig::for_args(args);
        bad_huge.guard = GuardPolicy::Pages(1);

        check(
            MemoryMap::with_linux_hugetlb(2 * 1024 * 1024, bad_huge, HugePageSize::Explicit2Mb)
                .err()
                == Some(MapError::InvalidConfig),
            18,
        )?;

        let mut bad_huge_ps = MapConfig::for_page_size(4 * 1024 * 1024);
        bad_huge_ps.guard = GuardPolicy::None;

        check(
            MemoryMap::with_linux_hugetlb(4 * 1024 * 1024, bad_huge_ps, HugePageSize::Explicit2Mb)
                .err()
                == Some(MapError::InvalidConfig),
            18,
        )?;
    }

    // Multiple coexisting maps with GuardPolicy::None and GuardPolicy::Pages(2) + Lazy/PopulateWrite.
    let mut cfg_no_guard = MapConfig::for_args(args);
    cfg_no_guard.guard = GuardPolicy::None;
    cfg_no_guard.huge_pages = HugePagePolicy::None;
    cfg_no_guard.prefault = PrefaultPolicy::Lazy;

    let mut map_a = MemoryMap::with_config(8192, cfg_no_guard).map_err(|_| 19)?;
    let mut cfg_guarded = MapConfig::for_args(args);
    cfg_guarded.guard = GuardPolicy::Pages(2);
    cfg_guarded.min_align = Align::PAGE_64K;

    let mut map_b = MemoryMap::with_config(100_000, cfg_guarded).map_err(|_| 20)?;
    check(map_b.alignment() >= Align::PAGE_64K, 21)?;
    check(map_b.capacity() >= 100_000, 22)?;

    // Over-configured `page_size` larger than host 4 KiB pages must still honor alignment
    // both with `GuardPolicy::None` and with `GuardPolicy::Pages(1)` + higher `min_align`.
    let mut cfg_64k_unguarded = MapConfig::for_page_size(65_536);
    cfg_64k_unguarded.guard = GuardPolicy::None;
    cfg_64k_unguarded.huge_pages = HugePagePolicy::None;
    let mut map_c = MemoryMap::with_config(65_536, cfg_64k_unguarded).map_err(|_| 201)?;
    check(map_c.alignment() == Align::PAGE_64K, 202)?;

    {
        let mut c = map_c.arena();
        let sc = c.alloc_zeroed::<u8>(65_536).map_err(|_| 203)?;
        check(sc.as_ptr().addr().is_multiple_of(65_536), 204)?;
    }

    map_c.unmap().map_err(|_| 205)?;

    let mut cfg_64k_128k = MapConfig::for_page_size(65_536);
    cfg_64k_128k.guard = GuardPolicy::Pages(1);
    cfg_64k_128k.huge_pages = HugePagePolicy::None;
    cfg_64k_128k.min_align = Align::new(131_072).ok_or(206)?;
    let mut map_d = MemoryMap::with_config(65_536, cfg_64k_128k).map_err(|_| 207)?;
    check(map_d.alignment().as_usize() == 131_072, 208)?;

    {
        let mut d = map_d.arena();
        let sd = d.alloc_zeroed::<u8>(65_536).map_err(|_| 209)?;
        check(sd.as_ptr().addr().is_multiple_of(131_072), 210)?;
    }

    map_d.unmap().map_err(|_| 211)?;

    {
        let mut a = map_a.arena();
        let mut b = map_b.arena();
        let sa = a.alloc_copied::<u64>(64, 0x1122_3344).map_err(|_| 23)?;
        let sb = b
            .alloc_zeroed_aligned::<u64>(64, Align::PAGE_64K)
            .map_err(|_| 24)?;
        check(sb.as_ptr().addr().is_multiple_of(65_536), 25)?;
        sb[0] = sa[63];
        check(sb[0] == 0x1122_3344, 26)?;
    }

    map_a.unmap().map_err(|_| 27)?;
    map_b.unmap().map_err(|_| 28)?;
    Ok(())
}

#[inline(never)]
fn run_prefaulted_2mb_pass(args: &ProcessArgs) -> Result<(u64, u64), i32> {
    let size = 2 * 1024 * 1024;
    let mut map = MemoryMap::new(size, args).map_err(|_| 30)?;
    check(map.alignment() == Align::HUGE_2M, 31)?;
    check(map.capacity() >= size, 32)?;

    let faults_before = carbyne_sys::page_fault_counts().map_err(|_| 33)?;
    {
        let mut arena = map.arena();
        check(arena.is_virgin_zeroed(), 34)?;
        let words = arena.alloc_zeroed::<u64>(size / 8).map_err(|_| 35)?;
        check(words.as_ptr().addr().is_multiple_of(2 * 1024 * 1024), 36)?;
        check(words[0] == 0 && words[words.len() - 1] == 0, 37)?;

        // Touch every 4 KiB page across the entire 2 MiB (512-page) region.
        let step = 4096 / 8;
        let mut i = 0usize;
        while i < words.len() {
            words[i] = 0xdead_beef_cafe_babe;
            i += step;
        }
    }

    let faults_after = carbyne_sys::page_fault_counts().map_err(|_| 38)?;

    // Reuse root `map.arena()` after previous arena ended: dirty pages must still zero cleanly!
    {
        let mut reused = map.arena();
        check(!reused.is_virgin_zeroed(), 41)?;
        let words = reused.alloc_zeroed::<u64>(1024).map_err(|_| 42)?;
        check(words.iter().all(|&w| w == 0), 43)?;
    }

    map.unmap().map_err(|_| 44)?;
    Ok((
        faults_after.minor.saturating_sub(faults_before.minor),
        faults_after.major.saturating_sub(faults_before.major),
    ))
}

fn test_zero_page_faults_and_root_reuse(args: &ProcessArgs) -> Result<(), i32> {
    // Warm up once (`#[inline(never)]`) so user-mode emulators (QEMU TCG) finish JIT-translating
    // the function's basic blocks before measuring page faults across 512 touched pages.
    #[cfg(not(miri))]
    let _ = run_prefaulted_2mb_pass(args)?;
    let (minor_delta, major_delta) = run_prefaulted_2mb_pass(args)?;
    check(minor_delta <= 2, 39)?;
    check(major_delta == 0, 40)?;

    // First checkpoint of a virgin arena preserves `is_virgin_zeroed`, while the parent and
    // any subsequent checkpoint clear it.
    let mut virgin_map = MemoryMap::new(65_536, args).map_err(|_| 212)?;
    {
        let mut root = virgin_map.arena();
        check(root.is_virgin_zeroed(), 213)?;
        {
            let mut cp1 = root.checkpoint();
            check(cp1.is_virgin_zeroed(), 214)?;
            let buf = cp1.alloc_zeroed::<u64>(64).map_err(|_| 215)?;
            check(buf.iter().all(|&w| w == 0), 216)?;
            buf[0] = 0x55aa;
        }

        check(!root.is_virgin_zeroed(), 217)?;
        {
            let mut cp2 = root.checkpoint();
            check(!cp2.is_virgin_zeroed(), 218)?;
            let buf = cp2.alloc_zeroed::<u64>(64).map_err(|_| 219)?;
            check(buf[0] == 0, 220)?;
        }
    }

    virgin_map.unmap().map_err(|_| 221)?;

    Ok(())
}

fn test_zst_and_empty_slices(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(65_536, args).map_err(|_| 50)?;
    let mut arena = map.arena();
    let initial_rem = arena.remaining();

    // Huge count ZST allocations consume 0 bytes and satisfy strict symbolic alignment.
    let z_unit = arena.alloc_zeroed::<()>(1_000_000).map_err(|_| 51)?;
    let z_plain = arena
        .alloc_copied::<ZeroSizedPlain>(usize::MAX / 2, ZeroSizedPlain)
        .map_err(|_| 52)?;
    let zst_cache = arena
        .alloc_copied_aligned::<ZeroSizedAligned64>(512, ZeroSizedAligned64, Align::CACHE_LINE)
        .map_err(|_| 53)?;
    let zst_page = arena
        .alloc_uninit::<ZeroSizedAligned4K>(128)
        .map_err(|_| 54)?;

    let mut init_calls = 0usize;
    let z_with = arena
        .alloc_with::<ZeroSizedPlain, _>(17, |_| {
            init_calls += 1;
            ZeroSizedPlain
        })
        .map_err(|_| 55)?;

    check(z_unit.len() == 1_000_000, 56)?;
    check(z_plain.len() == usize::MAX / 2, 57)?;
    check(zst_cache.as_ptr().addr().is_multiple_of(64), 58)?;
    check(zst_page.as_ptr().addr().is_multiple_of(4096), 59)?;
    check(init_calls == 17 && z_with.len() == 17, 60)?;
    check(arena.remaining() == initial_rem, 61)?;

    // ZST Pool with Drop tracking + zero-capacity Pool.
    let drop_count = Cell::new(0usize);
    let empty_pool = arena.carve_pool::<u64>(0).map_err(|_| 62)?;
    check(
        empty_pool.capacity() == 0 && empty_pool.available() == 0,
        63,
    )?;

    check(empty_pool.acquire_one(1).is_none(), 64)?;

    let zst_pool = arena.carve_pool::<DropZst<'_>>(8).map_err(|_| 65)?;
    check(zst_pool.capacity() == 8 && zst_pool.available() == 8, 66)?;

    let mut leases: [Option<Lease<'_, DropZst<'_>>>; 5] = [const { None }; 5];
    let got = zst_pool.acquire_with(&mut leases, |_| DropZst(&drop_count));
    check(got == 5 && zst_pool.available() == 3, 67)?;
    check(drop_count.get() == 0, 68)?;

    leases[1] = None;
    leases[3] = None;
    check(drop_count.get() == 2 && zst_pool.available() == 5, 69)?;

    let released = zst_pool.release_batch(&mut leases);
    check(released == 3 && drop_count.get() == 5, 70)?;
    check(zst_pool.available() == 8, 71)?;

    // Exhaust arena completely, then verify `count == 0` non-ZST slices still succeed at 0 bytes.
    let rest_bytes = arena.remaining();
    let _exhaust = arena.alloc_uninit::<u8>(rest_bytes).map_err(|_| 72)?;
    check(arena.remaining() == 0, 73)?;

    let empty_u64 = arena.alloc_zeroed::<u64>(0).map_err(|_| 74)?;
    check(empty_u64.is_empty(), 75)?;
    check(
        arena.alloc_zeroed::<u8>(1).err() == Some(AllocError::OutOfMemory),
        76,
    )?;

    // Copying 1-byte `MaybeUninit<u8>::uninit()` must never read uninitialized bytes (Miri UB check).
    let mut uninit_map = MemoryMap::new(4096, args).map_err(|_| 222)?;
    {
        let mut u_arena = uninit_map.arena();
        let uninit_bytes = u_arena
            .alloc_copied::<MaybeUninit<u8>>(32, MaybeUninit::uninit())
            .map_err(|_| 223)?;
        check(uninit_bytes.len() == 32, 224)?;
        let _ = uninit_bytes[0].write(0x42);
    }

    uninit_map.unmap().map_err(|_| 225)?;

    Ok(())
}

fn test_pool_drop_reentrancy_and_rollback(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(131_072, args).map_err(|_| 80)?;
    let mut arena = map.arena();

    // Transactional rollback on Arena::split_array and Arena::carve_pool when OOM.
    let rem_before = arena.remaining();
    check(
        arena.split_array::<4>(65_536, Align::PAGE_4K).err() == Some(AllocError::OutOfMemory),
        81,
    )?;

    check(arena.remaining() == rem_before, 82)?;

    check(
        arena.carve_pool::<PageBlock>(64).err() == Some(AllocError::OutOfMemory),
        83,
    )?;

    check(arena.remaining() == rem_before, 84)?;

    let drops = Cell::new(0usize);
    let pool = arena
        .carve_pool_aligned::<DropRecord<'_>>(6, Align::CACHE_LINE)
        .map_err(|_| 85)?;
    check(pool.slot_alignment() == Align::CACHE_LINE, 86)?;

    // Dropping an uninitialized `Lease<MaybeUninit<DropRecord>>` MUST NOT invoke `DropRecord::drop`!
    {
        let mut uninit_batch: [Option<Lease<'_, MaybeUninit<DropRecord<'_>>>>; 3] =
            [const { None }; 3];
        let n = pool.acquire_uninit(&mut uninit_batch);
        check(n == 3 && pool.available() == 3, 87)?;
    }

    check(drops.get() == 0 && pool.available() == 6, 88)?;

    // Hostile reentrancy: `init` closure acquires & drops an extra slot from `pool` mid-batch!
    let mut held_side: Option<Lease<'_, DropRecord<'_>>> = None;
    let mut batch: [Option<Lease<'_, DropRecord<'_>>>; 4] = [const { None }; 4];
    pool.try_acquire_with(&mut batch, |idx| {
        if idx == 1 {
            // Acquire and immediately drop one slot, plus keep one slot alive!
            let temp = pool.acquire_one(DropRecord {
                counter: &drops,
                tag: 900,
            });

            drop(temp);
            held_side = pool.acquire_one(DropRecord {
                counter: &drops,
                tag: 901,
            });
        }

        DropRecord {
            counter: &drops,
            tag: u64::try_from(idx).unwrap_or(0) + 100,
        }
    })
    .map_err(|_| 89)?;

    // 1 temporary dropped inside `init`, 4 in `batch` + 1 in `held_side` = 5 in use, 1 available.
    check(drops.get() == 1, 90)?;
    check(pool.in_use() == 5 && pool.available() == 1, 91)?;
    check(
        batch[0]
            .as_ref()
            .is_some_and(|r| (&raw const **r).addr().is_multiple_of(64) && r.tag == 100),
        92,
    )?;

    // Hostile `try_acquire_with` rollback: `init` steals the last slot so `try_acquire_with` runs
    // out of capacity mid-flight and rolls back cleanly!
    drop(held_side);
    let _ = pool.release_batch(&mut batch);
    check(pool.available() == 6 && drops.get() == 6, 93)?;

    let mut stolen: Option<Lease<'_, DropRecord<'_>>> = None;
    let mut full_req: [Option<Lease<'_, DropRecord<'_>>>; 6] = [const { None }; 6];
    let res = pool.try_acquire_with(&mut full_req, |idx| {
        if idx == 2 {
            stolen = pool.acquire_one(DropRecord {
                counter: &drops,
                tag: 777,
            });
        }

        DropRecord {
            counter: &drops,
            tag: u64::try_from(idx).unwrap_or(0),
        }
    });

    check(res == Err(AllocError::OutOfMemory), 94)?;
    check(full_req.iter().all(Option::is_none), 95)?;
    check(stolen.is_some() && pool.in_use() == 1, 96)?;
    drop(stolen);
    check(pool.available() == 6, 97)?;

    // Verify cold-start sequential batch order, LIFO hot reuse, and foreign-pool `release_batch`.
    let pool_a = arena.carve_pool::<u64>(8).map_err(|_| 226)?;
    let pool_b = arena.carve_pool::<u64>(8).map_err(|_| 227)?;
    let mut cold_batch: [Option<Lease<'_, u64>>; 4] = [const { None }; 4];
    check(pool_a.acquire_zeroed(&mut cold_batch) == 4, 228)?;
    let a0 = (&raw const **cold_batch[0].as_ref().ok_or(229)?).addr();
    let a1 = (&raw const **cold_batch[1].as_ref().ok_or(229)?).addr();
    let a2 = (&raw const **cold_batch[2].as_ref().ok_or(229)?).addr();
    let a3 = (&raw const **cold_batch[3].as_ref().ok_or(229)?).addr();
    check(a1 == a0 + 8 && a2 == a1 + 8 && a3 == a2 + 8, 230)?;

    // Mix leases from `pool_a` and `pool_b` into one slice and release through `pool_a`.
    let b0 = pool_b.acquire_one(77).ok_or(231)?;
    let mut mixed: [Option<Lease<'_, u64>>; 3] =
        [cold_batch[0].take(), Some(b0), cold_batch[2].take()];
    check(pool_a.release_batch(&mut mixed) == 3, 232)?;
    check(pool_b.available() == 8, 233)?;
    check(pool_a.available() == 6, 234)?;

    // Next batch acquire must reuse LIFO: `a2` then `a0`.
    let mut hot_batch: [Option<Lease<'_, u64>>; 2] = [const { None }; 2];
    check(pool_a.acquire_copied(&mut hot_batch, 99) == 2, 235)?;
    let h0 = (&raw const **hot_batch[0].as_ref().ok_or(236)?).addr();
    let h1 = (&raw const **hot_batch[1].as_ref().ok_or(236)?).addr();
    check(h0 == a2 && h1 == a0, 237)?;
    let _ = pool_a.release_batch(&mut hot_batch);
    let _ = pool_a.release_batch(&mut cold_batch);
    check(pool_a.available() == 8, 238)?;

    Ok(())
}

fn test_e2e_engine_simulation(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(512 * 1024, args).map_err(|_| 100)?;
    let mut root = map.arena();

    // 1. Thread-per-core style static split into 4 isolated 64 KiB core arenas.
    let mut worker_arenas = root
        .split_array::<4>(64 * 1024, Align::PAGE_4K)
        .map_err(|_| 101)?;
    for (core_id, core_arena) in worker_arenas.iter_mut().enumerate() {
        check(core_arena.remaining() == 64 * 1024, 102)?;
        let metrics = core_arena.alloc_zeroed::<AtomicU64>(16).map_err(|_| 103)?;
        metrics[0].store(u64::try_from(core_id + 1).unwrap_or(0), Ordering::Relaxed);

        check(
            metrics[0].load(Ordering::Relaxed) == u64::try_from(core_id + 1).unwrap_or(0),
            104,
        )?;
    }

    // 2. Shared subsystem setup on primary worker: index table + aligned I/O packet pool + tick scratch.
    let mut primary_worker = worker_arenas.into_iter().next().ok_or(105)?;
    let index = primary_worker.alloc_zeroed::<u64>(256).map_err(|_| 106)?;
    let pkt_pool = primary_worker
        .carve_pool_aligned::<[u8; 512]>(16, Align::CACHE_LINE)
        .map_err(|_| 107)?;
    let mut scratch = primary_worker
        .carve_scratch(16 * 1024, Align::CACHE_LINE)
        .map_err(|_| 108)?;

    for tick in 0..16u64 {
        let mut scope = scratch.scope();
        let header = scope.alloc_copied::<u64>(32, tick).map_err(|_| 109)?;
        {
            let mut nested = scope.checkpoint();
            let temp = nested.alloc_zeroed::<u64>(64).map_err(|_| 110)?;
            check(temp.iter().all(|&x| x == 0), 111)?;
            temp[0] = header[0] + 10;
            index[usize::try_from(tick).unwrap_or(0)] = temp[0];
        }

        // `nested` rewound; allocate again in the same space inside `scope`.
        let after = scope.alloc_zeroed::<u64>(64).map_err(|_| 112)?;
        check(after[0] == 0, 113)?;

        let mut io_batch: [Option<Lease<'_, [u8; 512]>>; 8] = [const { None }; 8];
        let got = pkt_pool.acquire_zeroed(&mut io_batch);
        check(got == 8, 114)?;
        if let Some(pkt) = &mut io_batch[0] {
            pkt[0] = u8::try_from(tick & 0xff).unwrap_or(0);
        }
    }

    check(index[0] == 10 && index[15] == 25, 115)?;
    check(pkt_pool.available() == 16, 116)?;

    Ok(())
}

const fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn test_property_invariants(args: &ProcessArgs) -> Result<(), i32> {
    #[cfg(miri)]
    const ROUNDS: usize = 8;
    #[cfg(not(miri))]
    const ROUNDS: usize = 64;

    let mut map = MemoryMap::new(256 * 1024, args).map_err(|_| 120)?;
    let mut rng = 0x243f_6a88_85a3_08d3_u64;

    for _ in 0..ROUNDS {
        let mut root = map.arena();
        let align_shift = usize::try_from(next_u64(&mut rng) % 13).unwrap_or(0); // 1..=4096
        let align = Align::new(1usize << align_shift).ok_or(121)?;
        let count = usize::try_from((next_u64(&mut rng) % 64) + 1).unwrap_or(1);

        let slice_a = root
            .alloc_zeroed_aligned::<u64>(count, align)
            .map_err(|_| 122)?;
        check(
            slice_a.as_ptr().addr().is_multiple_of(align.as_usize()),
            123,
        )?;

        check(slice_a.iter().all(|&v| v == 0), 124)?;
        for (i, v) in slice_a.iter_mut().enumerate() {
            *v = u64::try_from(i).unwrap_or(0) ^ 0xa5a5_5a5a_f0f0_0f0f;
        }

        // Pool cold-start sequential property + LIFO hot-reuse property.
        let cap = u32::try_from((next_u64(&mut rng) % 12) + 4).unwrap_or(4);
        let pool = root.carve_pool::<u64>(cap).map_err(|_| 125)?;
        let l0 = pool.acquire_one(10).ok_or(126)?;
        let l1 = pool.acquire_one(20).ok_or(127)?;
        let addr0 = (&raw const *l0).addr();
        let addr1 = (&raw const *l1).addr();
        check(addr1 == addr0 + size_of::<u64>(), 128)?;

        // Returning `l1` then re-acquiring must hand back `addr1` (LIFO cache-hot reuse).
        drop(l1);
        let l1_reused = pool.acquire_one(30).ok_or(129)?;
        check(
            (&raw const *l1_reused).addr() == addr1 && *l1_reused == 30,
            130,
        )?;

        check(*l0 == 10, 131)?;
    }

    Ok(())
}

/// Multi-subsystem swarm & structure-aware fuzz test: randomizes pool capacities, scratch sizes,
/// alignments, odd-padded structs, cache-line blocks, batch sizes, and out-of-order releases while
/// verifying canary checksums and destructor counts against a reference model.
#[allow(clippy::too_many_lines)]
fn run_swarm_seed(map: &mut MemoryMap, seed: u64) -> Result<(), i32> {
    #[cfg(miri)]
    const STEPS: usize = 32;
    #[cfg(not(miri))]
    const STEPS: usize = 600;

    let mut rng = seed | 1;
    let mut root = map.arena();

    // Swarm feature weights per seed: vary tight vs roomy budgets and alignments.
    let scratch_cap = usize::try_from(1024 + (next_u64(&mut rng) % 8192)).unwrap_or(2048);
    let odd_cap = u32::try_from(4 + (next_u64(&mut rng) % 20)).unwrap_or(8);
    let line_cap = u32::try_from(2 + (next_u64(&mut rng) % 12)).unwrap_or(4);

    let permanent = root
        .alloc_with::<OddPadded, _>(16, |i| OddPadded {
            a: seed.wrapping_add(u64::try_from(i).unwrap_or(0)),
            b: u8::try_from(i & 0xff).unwrap_or(0),
            c: u32::try_from(i * 7).unwrap_or(0),
        })
        .map_err(|_| 140)?;

    let mut scratch = root
        .carve_scratch(scratch_cap, Align::CACHE_LINE)
        .map_err(|_| 141)?;
    let drop_counter = Cell::new(0usize);
    let mut expected_drops = 0usize;

    let odd_pool = root.carve_pool::<OddPadded>(odd_cap).map_err(|_| 142)?;
    let line_pool = root
        .carve_pool::<CacheLineBlock>(line_cap)
        .map_err(|_| 143)?;
    let drop_pool = root
        .carve_pool::<DropRecord<'_>>(odd_cap)
        .map_err(|_| 144)?;

    let mut odd_held: [Option<(Lease<'_, OddPadded>, u64)>; 24] = [const { None }; 24];
    let mut line_held: [Option<(Lease<'_, CacheLineBlock>, u64)>; 16] = [const { None }; 16];
    let mut drop_held: [Option<(Lease<'_, DropRecord<'_>>, u64)>; 24] = [const { None }; 24];

    for step in 0..STEPS {
        let op = next_u64(&mut rng) % 5;
        match op {
            // Batch acquire / overwrite in `odd_pool`
            0 => {
                let slot = usize::try_from(next_u64(&mut rng)).unwrap_or(0) % odd_held.len();
                let tag = next_u64(&mut rng);
                let val = OddPadded {
                    a: tag,
                    b: u8::try_from(tag & 0xff).unwrap_or(0),
                    c: u32::try_from(tag >> 32).unwrap_or(0),
                };

                if let Some(lease) = odd_pool.acquire_one(val) {
                    odd_held[slot] = Some((lease, tag));
                }
            }
            // Out-of-order release + canary check on `odd_held`
            1 => {
                let slot = usize::try_from(next_u64(&mut rng)).unwrap_or(0) % odd_held.len();
                if let Some((lease, tag)) = odd_held[slot].take() {
                    check(lease.a == tag, 145)?;
                    check(lease.b == u8::try_from(tag & 0xff).unwrap_or(0), 146)?;
                    check(lease.c == u32::try_from(tag >> 32).unwrap_or(0), 147)?;
                }
            }
            // Batch acquire on `line_pool`
            2 => {
                let mut batch: [Option<Lease<'_, CacheLineBlock>>; 4] = [const { None }; 4];
                let tag = next_u64(&mut rng);
                let got = line_pool.acquire_copied(&mut batch, CacheLineBlock([tag; 8]));

                for lease in batch.into_iter().take(got).flatten() {
                    check((&raw const *lease).addr().is_multiple_of(64), 148)?;
                    let dst_idx =
                        usize::try_from(next_u64(&mut rng)).unwrap_or(0) % line_held.len();
                    line_held[dst_idx] = Some((lease, tag));
                }
            }
            // Acquire / release `DropRecord` and verify exact destructor count
            3 => {
                let slot = usize::try_from(next_u64(&mut rng)).unwrap_or(0) % drop_held.len();
                if drop_held[slot].is_some() {
                    drop_held[slot] = None;
                    expected_drops += 1;
                    check(drop_counter.get() == expected_drops, 149)?;
                } else if let Some(uninit) = drop_pool.acquire_one_uninit() {
                    let tag = next_u64(&mut rng);
                    let lease = uninit.write(DropRecord {
                        counter: &drop_counter,
                        tag,
                    });

                    drop_held[slot] = Some((lease, tag));
                }
            }
            // Scoped scratch + nested checkpoint stress
            _ => {
                let mut scope = scratch.scope();
                let n = usize::try_from((next_u64(&mut rng) % 32) + 1).unwrap_or(1);
                if let Ok(buf) = scope.alloc_zeroed::<u64>(n) {
                    check(buf.iter().all(|&x| x == 0), 150)?;
                    buf[0] = u64::try_from(step).unwrap_or(0);
                    let mut cp = scope.checkpoint();
                    if let Ok(sub) = cp.alloc_copied::<u8>(37, 0x5a) {
                        check(sub[0] == 0x5a && sub[36] == 0x5a, 151)?;
                    }

                    check(buf[0] == u64::try_from(step).unwrap_or(0), 152)?;
                }
            }
        }
    }

    // Verify all surviving leases and permanent allocations have intact canaries!
    for (i, item) in permanent.iter().enumerate() {
        check(
            item.a == seed.wrapping_add(u64::try_from(i).unwrap_or(0)),
            153,
        )?;
    }

    for (lease, tag) in odd_held.into_iter().flatten() {
        check(lease.a == tag, 154)?;
    }

    for (lease, tag) in line_held.into_iter().flatten() {
        check(lease.0 == [tag; 8], 155)?;
    }

    for (lease, tag) in drop_held.into_iter().flatten() {
        check(lease.tag == tag, 156)?;
        expected_drops += 1;
    }

    check(drop_counter.get() == expected_drops, 157)?;
    check(odd_pool.available() == odd_pool.capacity(), 158)?;
    check(line_pool.available() == line_pool.capacity(), 159)?;
    check(drop_pool.available() == drop_pool.capacity(), 160)?;

    Ok(())
}

fn test_swarm_fuzzer(args: &ProcessArgs) -> Result<(), i32> {
    #[cfg(miri)]
    const SEEDS: u64 = 4;
    #[cfg(not(miri))]
    const SEEDS: u64 = 32;

    let map_size = if cfg!(miri) { 64 * 1024 } else { 128 * 1024 };
    let mut map = MemoryMap::new(map_size, args).map_err(|_| 139)?;

    for s in 0..SEEDS {
        let seed = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(s + 1);
        run_swarm_seed(&mut map, seed)?;
    }

    map.unmap().map_err(|_| 161)?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn test_miri_aliasing_traits_and_boundaries(args: &ProcessArgs) -> Result<(), i32> {
    struct SimpleHasher(u64);
    impl Hasher for SimpleHasher {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.0 = self
                    .0
                    .wrapping_mul(1_099_511_628_211)
                    .wrapping_add(u64::from(b));
            }
        }
    }

    struct BufFmt {
        buf: [u8; 64],
        len: usize,
    }

    impl Write for BufFmt {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.buf.len() - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
            Ok(())
        }
    }

    let mut map = MemoryMap::new(131_072, args).map_err(|_| 170)?;
    {
        let mut root = map.arena();

        // 1. Zero-byte `split`, `split_array::<0>`, and `carve_scratch(0)` preserve `is_virgin_zeroed`.
        check(root.is_virgin_zeroed(), 171)?;
        let empty_split = root.split(0, Align::of::<u8>()).map_err(|_| 172)?;
        check(
            empty_split.is_virgin_zeroed() && root.is_virgin_zeroed(),
            173,
        )?;

        let empty_arr = root
            .split_array::<0>(64, Align::of::<u8>())
            .map_err(|_| 174)?;
        check(empty_arr.is_empty() && root.is_virgin_zeroed(), 175)?;
        let mut empty_sc = root.carve_scratch(0, Align::of::<u8>()).map_err(|_| 176)?;

        check(
            empty_sc.capacity() == 0
                && empty_sc.scope().remaining() == 0
                && root.is_virgin_zeroed(),
            177,
        )?;

        // 2. Active `&mut T` borrow held across sibling drop, batch release, and re-acquire (Stacked & Tree Borrows).
        let pool = root.carve_pool::<u64>(4).map_err(|_| 178)?;
        let mut l0 = pool.acquire_one(111).ok_or(179)?;
        let l1 = pool.acquire_one(222).ok_or(179)?;
        let live_mut: &mut u64 = &mut l0;
        *live_mut = 333;
        drop(l1);
        let mut sib: [Option<Lease<'_, u64>>; 3] = [const { None }; 3];
        check(pool.acquire_copied(&mut sib, 444) == 3, 180)?;
        check(pool.release_batch(&mut sib) == 3, 180)?;
        *live_mut += 1;
        check(*l0 == 334, 181)?;

        // 3. Pre-populated `out` slice in `try_acquire_*`: capacity freed by pre-release satisfies request.
        let mut pre: [Option<Lease<'_, u64>>; 4] = [Some(l0), None, None, None];
        pool.try_acquire_copied(&mut pre, 555).map_err(|_| 182)?;
        check(
            pool.available() == 0 && pre.iter().all(|x| x.as_deref() == Some(&555)),
            183,
        )?;

        pool.try_acquire_zeroed(&mut pre).map_err(|_| 184)?;
        check(pre.iter().all(|x| x.as_deref() == Some(&0)), 185)?;

        // 4. Exercise `Lease` traits (`AsRef`, `AsMut`, `Borrow`, `BorrowMut`, `Debug`, `Eq`, `Ord`, `Hash`).
        let mut la = pre[0].take().ok_or(186)?;
        let lb = pre[1].take().ok_or(186)?;
        *la.as_mut() = 10;
        *BorrowMut::<u64>::borrow_mut(&mut la) = 20;
        check(*la.as_ref() == 20 && *Borrow::<u64>::borrow(&la) == 20, 187)?;

        check(
            la != lb && la > lb && la.cmp(&lb) == CmpOrdering::Greater,
            188,
        )?;

        let mut h = SimpleHasher(0);
        la.hash(&mut h);
        check(h.finish() != 0, 189)?;

        let mut fmt_out = BufFmt {
            buf: [0; 64],
            len: 0,
        };

        let _ = write!(&mut fmt_out, "{la:?} {pool:?}");
        check(fmt_out.len > 0, 190)?;
        drop(la);
        drop(lb);
        let _ = pool.release_batch(&mut pre);

        // 5. Complete `Zeroable` type coverage + ZST `Pool` (`ZeroSizedAligned4K` simultaneous `&mut`).
        let z_bool = root.alloc_zeroed::<bool>(4).map_err(|_| 191)?;
        let z_char = root.alloc_zeroed::<char>(4).map_err(|_| 191)?;
        let z_f32 = root.alloc_zeroed::<f32>(4).map_err(|_| 191)?;
        let z_f64 = root.alloc_zeroed::<f64>(4).map_err(|_| 191)?;
        let const_ptrs = root.alloc_zeroed::<*const u8>(4).map_err(|_| 191)?;
        let mut_ptrs = root.alloc_zeroed::<*mut u8>(4).map_err(|_| 191)?;
        let atomic_ptrs = root.alloc_zeroed::<AtomicPtr<u8>>(4).map_err(|_| 191)?;
        let z_opt = root
            .alloc_zeroed::<Option<NonNull<u64>>>(4)
            .map_err(|_| 191)?;
        let plain_cells = root.alloc_zeroed::<Cell<u64>>(4).map_err(|_| 191)?;
        let raw_cells = root.alloc_zeroed::<UnsafeCell<u32>>(4).map_err(|_| 191)?;
        let z_wrap = root.alloc_zeroed::<Wrapping<u64>>(4).map_err(|_| 191)?;
        let z_sat = root.alloc_zeroed::<Saturating<u32>>(4).map_err(|_| 191)?;
        let z_tup1 = root.alloc_zeroed::<(u8,)>(4).map_err(|_| 191)?;
        let z_tup3 = root.alloc_zeroed::<(u8, u64, u16)>(4).map_err(|_| 191)?;

        check(
            !z_bool[0] && z_char[0] == '\0' && z_f32[0] == 0.0 && z_f64[0] == 0.0,
            192,
        )?;

        check(
            const_ptrs[0].is_null()
                && mut_ptrs[0].is_null()
                && atomic_ptrs[0].load(Ordering::Relaxed).is_null(),
            193,
        )?;

        check(
            z_opt[0].is_none() && plain_cells[0].get() == 0 && *raw_cells[0].get_mut() == 0,
            194,
        )?;

        check(
            z_wrap[0].0 == 0 && z_sat[0].0 == 0 && z_tup1[0].0 == 0 && z_tup3[0] == (0, 0, 0),
            195,
        )?;

        let zpool = root.carve_pool::<ZeroSizedAligned4K>(4).map_err(|_| 196)?;
        let mut zbatch: [Option<Lease<'_, ZeroSizedAligned4K>>; 2] = [const { None }; 2];
        check(
            zpool.acquire_copied(&mut zbatch, ZeroSizedAligned4K) == 2,
            197,
        )?;

        let mut za = zbatch[0].take().ok_or(198)?;
        let mut zb = zbatch[1].take().ok_or(198)?;
        let rza: &mut ZeroSizedAligned4K = &mut za;
        let rzb: &mut ZeroSizedAligned4K = &mut zb;

        check(
            (&raw const *rza).addr().is_multiple_of(4096) && *rza == *rzb,
            199,
        )?;

        drop(za);
        drop(zb);

        // 6. Exact `ensure_two_chunks_fit` boundary: 4 x `u64` slots (32B) + 4 x `NonNull<u8>` (32B) = 64B.
        let mut exact_63 = root.split(63, Align::of::<u64>()).map_err(|_| 200)?;
        check(
            exact_63.carve_pool::<u64>(4).err() == Some(AllocError::OutOfMemory),
            200,
        )?;

        check(exact_63.remaining() == 63, 200)?;
        let mut exact_64 = root.split(64, Align::of::<u64>()).map_err(|_| 200)?;
        let exact_pool = exact_64.carve_pool::<u64>(4).map_err(|_| 200)?;
        check(exact_pool.capacity() == 4 && exact_64.remaining() == 0, 200)?;
    }

    map.unmap().map_err(|_| 200)?;
    Ok(())
}

fn test_scratch_zeroize_all(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(16_384, args).map_err(|_| 230)?;
    {
        let mut arena = map.arena();
        let mut scratch = arena
            .carve_scratch(1024, Align::CACHE_LINE)
            .map_err(|_| 231)?;
        {
            let mut scope = scratch.scope();
            let secret = scope.alloc_copied::<u8>(256, 0xCC).map_err(|_| 232)?;
            check(secret.iter().all(|&b| b == 0xCC), 233)?;
        }

        scratch.zeroize_all();
        // Verify virgin-zeroed state was restored and memory was scrubbed.
        let mut scope2 = scratch.scope();
        check(scope2.is_virgin_zeroed(), 234)?;
        let buf = scope2.alloc_zeroed::<u8>(256).map_err(|_| 234)?;
        check(buf.iter().all(|&b| b == 0), 235)?;
    }

    map.unmap().map_err(|_| 236)?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn test_mutation_gaps(args: &ProcessArgs) -> Result<(), i32> {
    use core::error::Error as _;

    struct SmallBuf {
        buf: [u8; 128],
        len: usize,
    }
    impl SmallBuf {
        const fn new() -> Self {
            Self {
                buf: [0u8; 128],
                len: 0,
            }
        }
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
        }
    }
    impl Write for SmallBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let take = bytes.len().min(self.buf.len().saturating_sub(self.len));
            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            Ok(())
        }
    }

    // Align::HUGE_1G constant arithmetic.
    check(Align::HUGE_1G.as_usize() == 1024 * 1024 * 1024, 240)?;

    // Display and Error::source for MapError and AllocError.
    let mut b = SmallBuf::new();
    let _ = write!(b, "{}", MapError::InvalidSize);
    check(!b.as_str().is_empty(), 241)?;
    check(MapError::InvalidSize.source().is_none(), 242)?;
    let sys_err = MapError::Sys(carbyne_sys::OsError::from_linux(22));
    check(sys_err.source().is_some(), 243)?;
    let mut b2 = SmallBuf::new();
    let _ = write!(b2, "{}", AllocError::OutOfMemory);
    check(!b2.as_str().is_empty(), 244)?;

    // zero_init_slice must zero dirty non-ZST bytes and handle empty/ZST slices.
    let mut dirty = [MaybeUninit::new(0xA5u8); 8];
    let zeroed = carbyne_alloc::zero_init_slice(&mut dirty);
    check(zeroed.iter().all(|&x| x == 0), 245)?;
    let mut empty_u8: [MaybeUninit<u8>; 0] = [];
    check(
        carbyne_alloc::zero_init_slice(&mut empty_u8).is_empty(),
        246,
    )?;
    let mut zst_arr = [MaybeUninit::<()>::uninit(); 4];
    check(carbyne_alloc::zero_init_slice(&mut zst_arr).len() == 4, 247)?;

    // MemoryMap accessors and boundary checks.
    let mut cfg = MapConfig::for_args(args);
    cfg.guard = GuardPolicy::None;
    let map_no_guard = MemoryMap::with_config(4096, cfg).map_err(|_| 248)?;
    check(map_no_guard.page_size() >= 4096, 249)?;
    check(!map_no_guard.has_guard_pages(), 250)?;
    map_no_guard.unmap().map_err(|_| 251)?;

    let mut cfg_guard = MapConfig::for_args(args);
    cfg_guard.guard = GuardPolicy::Pages(1);
    let mut map = MemoryMap::with_config(65_536, cfg_guard).map_err(|_| 252)?;
    check(map.has_guard_pages(), 253)?;
    check(map.page_size() == args.page_size().max(4096), 254)?;

    // MAX_ALLOC_BYTES boundary checks on MemoryMap::with_config.
    let over_max = (isize::MAX as usize) + 1;
    check(
        MemoryMap::new(over_max, args).err() == Some(MapError::InvalidSize),
        255,
    )?;
    let mut huge_ps = MapConfig::for_args(args);
    huge_ps.page_size = over_max;
    check(
        MemoryMap::with_config(4096, huge_ps).err() == Some(MapError::InvalidPageSize),
        256,
    )?;
    // Size <= isize::MAX that rounds up past isize::MAX.
    check(
        MemoryMap::new(isize::MAX as usize, args).err() == Some(MapError::InvalidSize),
        257,
    )?;

    {
        let mut root = map.arena();
        let base_align = root.base_alignment();

        // Exact base_align boundary on split and carve_scratch.
        let sub = root.split(64, base_align).map_err(|_| 258)?;
        check(sub.remaining() == 64, 259)?;
        let scratch = root.carve_scratch(128, base_align).map_err(|_| 260)?;
        check(scratch.capacity() == 128, 261)?;

        // split_array with N=4 and unaligned bytes_each exercises stride and index math.
        let mut arr_arena = root.split(4096, Align::CACHE_LINE).map_err(|_| 262)?;
        let parts: [carbyne_alloc::Arena<'_>; 4] = arr_arena
            .split_array::<4>(33, Align::CACHE_LINE)
            .map_err(|_| 263)?;
        for p in &parts {
            check(p.remaining() == 33, 264)?;
        }
        // split_array MAX_ALLOC_BYTES boundary.
        check(
            arr_arena
                .split_array::<2>(over_max / 2 + 1, Align::BYTE)
                .err()
                == Some(AllocError::LayoutOverflow),
            265,
        )?;

        // alloc_zeroed_aligned / alloc_uninit_aligned with count == 0 (non-ZST) and ZST (count > 0)
        // on a 1-byte-misaligned exhausted arena so falling through to split_raw would OOM.
        let mut tight = root.split(1, Align::BYTE).map_err(|_| 266)?;
        let _ = tight.alloc_uninit::<u8>(1).map_err(|_| 266)?;
        check(
            tight
                .alloc_zeroed_aligned::<u64>(0, Align::CACHE_LINE)
                .map_err(|_| 266)?
                .is_empty(),
            267,
        )?;
        check(
            tight
                .alloc_uninit_aligned::<u64>(0, Align::CACHE_LINE)
                .map_err(|_| 268)?
                .is_empty(),
            269,
        )?;
        check(
            tight
                .alloc_zeroed_aligned::<()>(3, Align::CACHE_LINE)
                .map_err(|_| 270)?
                .len()
                == 3,
            271,
        )?;
        check(
            tight
                .alloc_uninit_aligned::<()>(3, Align::CACHE_LINE)
                .map_err(|_| 272)?
                .len()
                == 3,
            273,
        )?;

        // checked_slice_bytes MAX_ALLOC_BYTES guard (does not overflow usize, but > isize::MAX).
        check(
            root.alloc_uninit::<u64>((isize::MAX as usize) / 8 + 1)
                .err()
                == Some(AllocError::LayoutOverflow),
            273,
        )?;

        // split_raw and ensure_chunks_fit boundaries (tight padding check catches `-` -> `+`/`/`).
        check(
            root.split_raw(over_max, Align::BYTE).err() == Some(AllocError::LayoutOverflow),
            274,
        )?;
        check(
            root.split_raw(isize::MAX as usize, Align::BYTE).err() == Some(AllocError::OutOfMemory),
            275,
        )?;
        let fit_arena = root.split(72, Align::CACHE_LINE).map_err(|_| 276)?;
        check(
            fit_arena
                .ensure_chunks_fit(&[(1, Align::BYTE), (8, Align::CACHE_LINE)])
                .is_ok(),
            276,
        )?;
        let tight_fit = root.split(71, Align::CACHE_LINE).map_err(|_| 276)?;
        check(
            tight_fit
                .ensure_chunks_fit(&[(1, Align::BYTE), (8, Align::CACHE_LINE)])
                .err()
                == Some(AllocError::OutOfMemory),
            276,
        )?;
        check(
            root.ensure_chunks_fit(&[(over_max, Align::BYTE)]).err()
                == Some(AllocError::LayoutOverflow),
            277,
        )?;
        check(
            root.ensure_chunks_fit(&[(isize::MAX as usize, Align::BYTE)])
                .err()
                == Some(AllocError::OutOfMemory),
            278,
        )?;

        // Pool methods: try_acquire_uninit, try_acquire_zeroed, try_acquire_copied,
        // acquire_one_with, release_uninit_batch, find_first_some (4-wide), Lease::eq.
        let pool = root.carve_pool::<u64>(6).map_err(|_| 279)?;

        // acquire_one_with
        let l1 = pool.acquire_one_with(|| 0x1234_5678).ok_or(280)?;
        let l2 = pool.acquire_one_with(|| 0x1234_5678).ok_or(281)?;
        let l3 = pool.acquire_one_with(|| 0x9999_0000).ok_or(282)?;
        check(*l1 == 0x1234_5678, 283)?;
        check(l1 == l2, 284)?;
        check(l1 != l3, 285)?;
        drop(l1);
        drop(l2);
        drop(l3);

        // try_acquire_uninit: exact capacity, under capacity, over capacity.
        let mut ubatch: [Option<Lease<'_, MaybeUninit<u64>>>; 6] = [const { None }; 6];
        pool.try_acquire_uninit(&mut ubatch).map_err(|_| 286)?;
        check(pool.available() == 0, 287)?;
        check(pool.release_uninit_batch(&mut ubatch) == 6, 288)?;
        check(pool.release_uninit_batch(&mut ubatch) == 0, 289)?;

        let mut ubatch_small: [Option<Lease<'_, MaybeUninit<u64>>>; 2] = [const { None }; 2];
        pool.try_acquire_uninit(&mut ubatch_small)
            .map_err(|_| 290)?;
        check(pool.available() == 4, 291)?;
        check(pool.release_uninit_batch(&mut ubatch_small) == 2, 292)?;

        let mut ubatch_too_big: [Option<Lease<'_, MaybeUninit<u64>>>; 7] = [const { None }; 7];
        check(
            pool.try_acquire_uninit(&mut ubatch_too_big).err() == Some(AllocError::OutOfMemory),
            293,
        )?;

        // try_acquire_zeroed / try_acquire_copied: exact, under capacity, and over capacity.
        let mut zbatch: [Option<Lease<'_, u64>>; 6] = [const { None }; 6];
        pool.try_acquire_zeroed(&mut zbatch).map_err(|_| 294)?;
        check(pool.available() == 0, 295)?;
        check(pool.release_batch(&mut zbatch) == 6, 296)?;
        let mut zsmall: [Option<Lease<'_, u64>>; 2] = [const { None }; 2];
        pool.try_acquire_zeroed(&mut zsmall).map_err(|_| 296)?;
        check(
            pool.available() == 4 && pool.release_batch(&mut zsmall) == 2,
            296,
        )?;
        pool.try_acquire_copied(&mut zbatch, 77).map_err(|_| 297)?;
        check(pool.available() == 0, 298)?;
        check(pool.release_batch(&mut zbatch) == 6, 299)?;
        pool.try_acquire_copied(&mut zsmall, 88).map_err(|_| 299)?;
        check(
            pool.available() == 4 && pool.release_batch(&mut zsmall) == 2,
            299,
        )?;

        // find_first_some: exercise each lane of the 4-wide prefix scan and multi-Some pairs
        // so bitwise `|` cannot be mutated to `^` or `&`.
        for pattern in [
            [true, false, false, false],
            [false, true, false, false],
            [false, false, true, false],
            [false, false, false, true],
            [true, true, false, false],
            [false, true, true, false],
            [false, false, true, true],
            [true, false, false, true],
        ] {
            let mut slots: [Option<Lease<'_, u64>>; 4] = [const { None }; 4];
            for (idx, &fill) in pattern.iter().enumerate() {
                if fill {
                    slots[idx] = pool.acquire_one_with(|| 9);
                }
            }
            // Calling acquire_copied on `slots` must clear all pre-existing leases via find_first_some.
            let got = pool.acquire_copied(&mut slots, 42);
            check(got == 4 && pool.available() == 2, 300)?;
            let _ = pool.release_batch(&mut slots);
            check(pool.available() == 6, 301)?;
        }
    }

    map.unmap().map_err(|_| 302)?;
    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_config_and_map_errors(args)?;
    test_zero_page_faults_and_root_reuse(args)?;
    test_zst_and_empty_slices(args)?;
    test_pool_drop_reentrancy_and_rollback(args)?;
    test_miri_aliasing_traits_and_boundaries(args)?;
    test_scratch_zeroize_all(args)?;
    test_mutation_gaps(args)?;
    test_e2e_engine_simulation(args)?;
    test_property_invariants(args)?;
    test_swarm_fuzzer(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"alloc_suite ok\n");
            0
        }
        Err(code) => code,
    }
}
