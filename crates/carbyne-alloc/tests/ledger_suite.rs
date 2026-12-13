#![no_std]
#![no_main]

//! Memory ledger snapshots. Runs in both feature configurations: with `mem-ledger` it checks
//! the recorded regions, without it that the handle is inert.

use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn small_map(bytes: usize) -> Result<MemoryMap, i32> {
    let cfg = MapConfig {
        // Apple Silicon has 16 KiB pages and refuses a 4 KiB map.
        page_size: carbyne_sys::os::mem::page_size(),
        min_align: Align::PAGE_4K,
        guard: GuardPolicy::None,
        huge_pages: HugePagePolicy::None,
        prefault: PrefaultPolicy::Lazy,
        lock_in_ram: false,
        exclude_core_dump: false,
    };

    MemoryMap::with_config(bytes, cfg).map_err(|_| 1)
}

#[cfg(not(feature = "mem-ledger"))]
fn run() -> Result<(), i32> {
    let mut map = small_map(65_536)?;
    check(!map.ledger().is_enabled(), 10)?;

    let mut arena = map.arena().tagged("root");
    arena.section("a");
    let pool = arena.carve_pool::<u64>(4).map_err(|_| 11)?.tagged("pool");
    let _lease = pool.acquire_one(1).ok_or(12)?;
    let _scratch = arena
        .carve_scratch(128, Align::BYTE)
        .map_err(|_| 13)?
        .tagged("scratch");

    let mut lines = 0usize;
    arena.ledger().write_jsonl("m", 0, 0, &mut |_| lines += 1);
    check(lines == 0 && !arena.ledger().is_enabled(), 14)
}

#[cfg(feature = "mem-ledger")]
#[allow(
    clippy::large_stack_arrays,
    clippy::naive_bytecount,
    clippy::too_many_lines
)]
mod on {
    use core::mem::MaybeUninit;

    use carbyne_alloc::{Align, Arena, Gauge, Lease, Ledger};

    use super::{check, small_map};

    const DUMP_BYTES: usize = 96 * 1024;

    struct Dump {
        buf: [u8; DUMP_BYTES],
        len: usize,
        lines: usize,
        well_formed: bool,
    }

    impl Dump {
        fn take(ledger: Ledger<'_>, map: &str, seq: u64, t_ns: u64) -> Self {
            let mut dump = Self {
                buf: [0; DUMP_BYTES],
                len: 0,
                lines: 0,
                well_formed: true,
            };

            ledger.write_jsonl(map, seq, t_ns, &mut |line| {
                let quotes = line.iter().filter(|&&b| b == b'"').count();
                let escaped = line.windows(2).filter(|w| w == b"\\\"").count();
                dump.well_formed &= line.starts_with(b"{\"rec\":\"region\",")
                    && line.ends_with(b"}\n")
                    && line.iter().filter(|&&b| b == b'\n').count() == 1
                    && (quotes - escaped) % 2 == 0;
                dump.lines += 1;
                if let Some(dst) = dump.buf.get_mut(dump.len..dump.len + line.len()) {
                    dst.copy_from_slice(line);
                    dump.len += line.len();
                } else {
                    dump.well_formed = false;
                }
            });

            dump
        }

        /// The single line whose `path` is exactly `path`.
        fn line(&self, path: &str) -> Option<&str> {
            let text = core::str::from_utf8(&self.buf[..self.len]).ok()?;
            let mut found = None;
            for line in text.lines() {
                let Some(start) = line.find("\"path\":\"") else {
                    continue;
                };

                let rest = &line[start + 8..];
                if rest.starts_with(path) && rest[path.len()..].starts_with("\",") {
                    if found.is_some() {
                        return None;
                    }

                    found = Some(line);
                }
            }

            found
        }

        fn has(&self, path: &str, fields: &[&str]) -> bool {
            self.line(path)
                .is_some_and(|line| fields.iter().all(|field| line.contains(field)))
        }
    }

    fn regions_and_counters() -> Result<(), i32> {
        let mut map = small_map(1 << 20)?;
        check(map.ledger().is_enabled(), 100)?;

        {
            let mut arena = map.arena().tagged("root");
            arena.section("a");
            let _ = arena.alloc_uninit::<u8>(100).map_err(|_| 101)?;
            let _ = arena.alloc_uninit::<u64>(4).map_err(|_| 102)?;

            let mut sub = arena
                .split(4096, Align::CACHE_LINE)
                .map_err(|_| 103)?
                .tagged("sub");
            let _ = sub.alloc_zeroed::<u8>(1000).map_err(|_| 104)?;

            let mut scratch = arena
                .carve_scratch(8192, Align::BYTE)
                .map_err(|_| 105)?
                .tagged("scr");
            {
                let mut scope = scratch.scope();
                let _ = scope.alloc_uninit::<u8>(3000).map_err(|_| 106)?;
                // Carves inside a scope raise the peak but register no regions.
                scope.section("ignored");
                let _ = scope.carve_pool::<u64>(4).map_err(|_| 107)?;
            }
            {
                let mut scope = scratch.scope();
                let _ = scope.alloc_uninit::<u8>(1000).map_err(|_| 108)?;
            }

            let pool = arena.carve_pool::<u64>(8).map_err(|_| 109)?.tagged("pool");
            let mut held: [Option<Lease<'_, u64>>; 5] = [const { None }; 5];
            check(pool.acquire_copied(&mut held, 7) == 5, 110)?;
            held[0] = None;
            held[1] = None;
            let again = pool.acquire_one(9).ok_or(111)?;
            // 8 slots, 4 in use: a batch of 6 gets 4 and records 2 failures.
            let mut burst: [Option<Lease<'_, MaybeUninit<u64>>>; 6] = [const { None }; 6];
            check(pool.acquire_uninit(&mut burst) == 4, 112)?;
            check(pool.acquire_one(1).is_none(), 113)?;
            check(
                pool.try_acquire_uninit(&mut [None, None, None]).is_err(),
                114,
            )?;
            check(pool.release_uninit_batch(&mut burst) == 4, 115)?;
            drop(again);

            arena.section("b");
            let _ = arena.alloc_uninit::<u8>(10).map_err(|_| 116)?;
            {
                let mut cp = arena.checkpoint();
                let _ = cp.alloc_uninit::<u8>(50_000).map_err(|_| 117)?;
            }

            let dump = Dump::take(arena.ledger(), "m\"1", 3, 99);
            check(dump.well_formed && dump.lines == 6, 120)?;
            check(
                dump.has(
                    "root",
                    &["\"map\":\"m\\\"1\",\"seq\":3,\"t_ns\":99,\"id\":0,"],
                ),
                121,
            )?;
            check(
                dump.has(
                    "root/a",
                    &[
                        "\"kind\":\"section\"",
                        "\"offset\":0,",
                        "\"allocs\":2,",
                        "\"alloc_bytes\":132,",
                        "\"largest_alloc_bytes\":100}",
                    ],
                ),
                122,
            )?;
            // 4 bytes align the u64s after 100 bytes; `sub` and `pool` add their own lead pads.
            let a_line = dump.line("root/a").ok_or(123)?;
            check(!a_line.contains("\"pad_bytes\":4,"), 124)?;
            check(
                dump.has(
                    "root/a/sub",
                    &[
                        "\"kind\":\"arena\"",
                        "\"offset\":192,",
                        "\"len_bytes\":4096,",
                        "\"lead_pad_bytes\":56,",
                        "\"used_bytes\":1000,",
                        "\"peak_bytes\":1000,",
                        "\"unused_bytes\":3096,",
                        "\"peak_util_pct\":24,",
                    ],
                ),
                125,
            )?;
            check(
                dump.has(
                    "root/a/scr",
                    &[
                        "\"kind\":\"scratch\"",
                        "\"len_bytes\":8192,",
                        "\"used_bytes\":0,",
                        "\"peak_bytes\":3064,",
                        "\"unused_bytes\":5128,",
                    ],
                ),
                126,
            )?;
            check(
                dump.has(
                    "root/a/pool",
                    &[
                        "\"kind\":\"pool\"",
                        "\"len_bytes\":128,",
                        "\"type\":\"u64\"",
                        "\"slot_bytes\":8,",
                        "\"capacity\":8,",
                        "\"overhead_bytes\":64,",
                        "\"in_use\":3,",
                        "\"peak_in_use\":8,",
                        "\"acquires\":10,",
                        "\"failed_acquires\":6}",
                        "\"unused_bytes\":0,",
                        "\"peak_util_pct\":100,",
                    ],
                ),
                127,
            )?;
            check(
                dump.has(
                    "root/b",
                    &[
                        "\"allocs\":1,",
                        "\"alloc_bytes\":10,",
                        "\"len_bytes\":10,",
                        "\"peak_bytes\":50010,",
                    ],
                ),
                128,
            )?;
            // The checkpoint raised the root peak but not its committed use.
            let root = dump.line("root").ok_or(129)?;
            let used = field(root, "used_bytes").ok_or(130)?;
            let peak = field(root, "peak_bytes").ok_or(131)?;
            check(peak == used + 50_000, 132)?;
            check(
                field(root, "unused_bytes") == Some((1 << 20) - peak)
                    && field(root, "regions") == Some(6)
                    && field(root, "dropped_regions") == Some(0),
                133,
            )?;
        }

        // The map handle sees the same table after every borrow has ended.
        let dump = Dump::take(map.ledger(), "m", 0, 0);
        check(
            dump.lines == 6 && dump.has("root/a/pool", &["\"in_use\":0,"]),
            134,
        )
    }

    fn field(line: &str, name: &str) -> Option<usize> {
        let mut key = [0u8; 40];
        let len = name.len() + 3;
        let slot = key.get_mut(..len)?;
        slot[0] = b'"';
        slot[1..=name.len()].copy_from_slice(name.as_bytes());
        slot[name.len() + 1] = b'"';
        slot[name.len() + 2] = b':';
        let start = line.find(core::str::from_utf8(slot).ok()?)? + len;
        let digits = line[start..].bytes().take_while(u8::is_ascii_digit).count();
        line[start..start + digits].parse().ok()
    }

    fn split_array_and_untagged() -> Result<(), i32> {
        let mut map = small_map(1 << 16)?;
        let mut arena = map.arena();
        let _ = arena.alloc_uninit::<u8>(1).map_err(|_| 200)?;
        let [_, mut second, _] = arena
            .split_array::<3>(100, Align::CACHE_LINE)
            .map_err(|_| 201)?;
        let _ = second.carve_pool::<[u8; 3]>(2).map_err(|_| 202)?;
        // Zero-sized carves own no region.
        let _ = arena.split(0, Align::BYTE).map_err(|_| 203)?;
        let _ = arena.split_raw(0, Align::CACHE_LINE).map_err(|_| 203)?;
        let _ = arena.carve_pool::<u64>(0).map_err(|_| 204)?;

        let dump = Dump::take(arena.ledger(), "m", 0, 0);
        check(dump.well_formed && dump.lines == 5, 205)?;
        check(
            dump.has(
                "map#0/arena#1",
                &["\"offset\":64,", "\"lead_pad_bytes\":63,"],
            ),
            206,
        )?;
        check(
            dump.has(
                "map#0/arena#2",
                &["\"offset\":192,", "\"lead_pad_bytes\":28,"],
            ),
            207,
        )?;
        check(
            dump.has("map#0/arena#3", &["\"offset\":320,", "\"len_bytes\":100,"]),
            208,
        )?;
        check(
            dump.has(
                "map#0/arena#2/pool#4",
                &[
                    "\"type\":\"[u8; 3]\"",
                    "\"slot_bytes\":3,",
                    "\"overhead_bytes\":18,",
                ],
            ),
            209,
        )?;
        check(
            dump.has("map#0", &["\"pad_bytes\":119,", "\"allocs\":1,"]),
            210,
        )
    }

    fn text_limits_and_table_overflow() -> Result<(), i32> {
        let mut map = small_map(1 << 16)?;
        let mut arena = map
            .arena()
            .tagged("0123456789012345678901234567890123456789012345\u{e9}\u{e9}");
        arena.section("q\"\\\n");

        let dump = Dump::take(arena.ledger(), "m", 0, 0);
        check(dump.well_formed && dump.lines == 2, 300)?;
        // 46 ASCII + one 2-byte char fill 48 bytes; the second char is dropped whole.
        check(
            dump.has(
                "0123456789012345678901234567890123456789012345\u{e9}",
                &["\"id\":0,"],
            ),
            301,
        )?;
        check(
            dump.has(
                "0123456789012345678901234567890123456789012345\u{e9}/q\\\"\\\\\\u000a",
                &["\"kind\":\"section\""],
            ),
            302,
        )?;

        // The table holds 64 regions under Miri and 1024 otherwise.
        let cap = if cfg!(miri) { 64 } else { 1024 };
        let extra = 75;
        for _ in 0..cap - 2 + extra {
            arena.section("s");
        }

        // After the table fills, allocations fall back to the arena's own node.
        let _ = arena.alloc_uninit::<u8>(77).map_err(|_| 303)?;
        let pool = arena.carve_pool::<u64>(2).map_err(|_| 304)?;
        check(pool.acquire_one(1).is_some(), 305)?;

        let mut lines = 0usize;
        let mut root_ok = false;
        arena.ledger().write_jsonl("m", 0, 0, &mut |line| {
            lines += 1;
            if let Ok(text) = core::str::from_utf8(line)
                && text.contains("\"id\":0,")
            {
                root_ok = field(text, "regions") == Some(cap)
                    && field(text, "dropped_regions") == Some(extra + 1)
                    && text.contains("\"largest_alloc_bytes\":77,");
            }
        });

        check(lines == cap && root_ok, 306)
    }

    fn root_reuse_accumulates() -> Result<(), i32> {
        let mut map = small_map(1 << 16)?;
        {
            let mut arena = map.arena();
            let _ = arena.alloc_uninit::<u8>(5000).map_err(|_| 400)?;
        }
        {
            let mut arena = map.arena();
            let _ = arena.alloc_uninit::<u8>(100).map_err(|_| 401)?;
        }

        let dump = Dump::take(map.ledger(), "m", 0, 0);
        check(
            dump.has(
                "map#0",
                &[
                    "\"peak_bytes\":5000,",
                    "\"allocs\":2,",
                    "\"alloc_bytes\":5100,",
                ],
            ),
            402,
        )?;
        map.unmap().map_err(|_| 403)
    }

    fn gauge_keeps_peak_and_failures() -> Result<(), i32> {
        let mut map = small_map(1 << 16)?;
        let mut arena = map.arena().tagged("root");
        let gauge = arena.gauge("slab", 48, 10);
        let _ = arena.alloc_uninit::<u8>(480).map_err(|_| 500)?;
        for in_use in [3, 7, 2] {
            gauge.observe(in_use);
        }
        gauge.failed(4);
        gauge.failed(1);

        let dump = Dump::take(arena.ledger(), "m", 0, 0);
        check(dump.well_formed && dump.lines == 2, 501)?;
        check(
            dump.has(
                "root/slab",
                &[
                    "\"kind\":\"gauge\"",
                    "\"len_bytes\":480,",
                    "\"peak_bytes\":336,",
                    "\"unused_bytes\":144,",
                    "\"peak_util_pct\":70,",
                    "\"slot_bytes\":48,",
                    "\"capacity\":10,",
                    "\"peak_in_use\":7,",
                    "\"failed_acquires\":5}",
                ],
            ),
            502,
        )
    }

    /// Handles with no `MemoryMap` behind them record and report nothing.
    fn unbacked_handles_are_inert() -> Result<(), i32> {
        Gauge::NONE.observe(1);
        Gauge::NONE.failed(1);

        let ledger = Arena::empty(Align::BYTE).ledger();
        let mut lines = 0usize;
        ledger.write_jsonl("m", 0, 0, &mut |_| lines += 1);
        check(!ledger.is_enabled() && lines == 0, 510)
    }

    pub(super) fn run() -> Result<(), i32> {
        regions_and_counters()?;
        split_array_and_untagged()?;
        text_limits_and_table_overflow()?;
        root_reuse_accumulates()?;
        gauge_keeps_peak_and_failures()?;
        unbacked_handles_are_inert()
    }
}

#[cfg(feature = "mem-ledger")]
fn run() -> Result<(), i32> {
    on::run()
}

fn main(_args: ProcessArgs) -> i32 {
    match run() {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"ledger_suite ok\n");
            0
        }
        Err(code) => carbyne_prop::fail_status("ledger_suite", code),
    }
}
