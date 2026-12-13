#![no_std]
#![no_main]

#[cfg(target_os = "linux")]
use carbyne_sys::os::linux::{AuxKey, SyntheticAux, SyntheticStackFrame};
use carbyne_sys::{CodeSpace, ErrorKind, OsError, ProcessArgs};
use core::ffi::CStr;

carbyne_sys::entry!(main);

mod submodule_hygiene_check {
    #[allow(dead_code)]
    const fn dummy_entry(_: carbyne_sys::ProcessArgs) -> i32 {
        0
    }

    // Regression check: `carbyne_sys::entry!` inside a private module must not trigger `unreachable_pub`
    // or collide when gated under `#[cfg(any())]`.
    #[cfg(any())]
    carbyne_sys::entry!(dummy_entry);
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PaddedRef<'a> {
    tag: u8,
    // 7 uninitialized padding bytes precede `ptr` on 64-bit targets.
    ptr: &'a u64,
    tail: u16,
    // 6 uninitialized trailing padding bytes follow `tail` on 64-bit targets.
}

#[repr(C, align(64))]
struct AlignedBuf([u8; 256]);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn verify_live_args(proc_args: ProcessArgs) -> Result<(), i32> {
    check(proc_args.argc() >= 1, 10)?;

    let first_arg = proc_args.arg(0).ok_or(11)?;
    check(!first_arg.is_empty(), 12)?;
    check(proc_args.arg(proc_args.argc()).is_none(), 13)?;

    let mut fwd_count = 0usize;
    let mut iter = proc_args.args();
    check(iter.len() == proc_args.argc(), 14)?;

    for item in &mut iter {
        if fwd_count == 0 {
            check(item == first_arg, 15)?;
        }

        fwd_count += 1;
    }

    check(fwd_count == proc_args.argc(), 16)?;
    check(iter.next().is_none(), 17)?;

    let back_last = proc_args.args().next_back().ok_or(18)?;
    let indexed_last = proc_args.arg(proc_args.argc() - 1).ok_or(19)?;
    check(back_last == indexed_last, 20)?;

    let page_sz = proc_args.page_size();
    check(page_sz >= 4096 && page_sz.is_power_of_two(), 21)?;
    check(page_sz == carbyne_sys::os::mem::page_size(), 21)?;

    let start = proc_args.start_info();
    check(start.page_size() == page_sz, 21)?;

    if let Some(rnd) = start.startup_random() {
        check(rnd.len() == 16, 22)?;
    }

    if let Some(exec_path) = start.executable_path() {
        check(!exec_path.is_empty(), 23)?;
    }

    #[cfg(target_vendor = "apple")]
    {
        let mut apple = carbyne_sys::os::darwin::apple_strings(&start);
        let first = apple.next().ok_or(24)?;
        check(!first.is_empty(), 25)?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_edge_case_frames() -> Result<(), i32> {
    // 1. Null and misaligned initial stack pointers return empty `ProcessArgs` safely.
    let null_args = SyntheticStackFrame::<0>::parse_null();
    check(null_args.argc() == 0, 30)?;
    check(null_args.env_count() == 0, 31)?;
    check(null_args.page_size() == 4096, 32)?;
    check(!null_args.is_secure(), 33)?;

    for offset in 1..align_of::<usize>() {
        let res = SyntheticStackFrame::<0>::parse_unaligned(offset).ok_or(34)?;
        check(res.argc() == 0 && res.env_count() == 0, 34)?;
    }

    // 2. `argc == 0` frame (Linux < 5.18 empty-argv `execve` layout) + bare key before `KEY=VAL`.
    let mut frame0 = SyntheticStackFrame::<14>::new();
    let az = frame0
        .build(
            0,
            &[],
            &[
                c"COMPLEX=a=b=c",
                c"EMPTY_VAL=",
                c"BARE_KEY",
                c"SHADOW",
                c"SHADOW=found",
            ],
            &[
                SyntheticAux::Int(AuxKey::PAGESZ, 16384),
                SyntheticAux::Int(AuxKey::SECURE, 1),
            ],
        )
        .ok_or(35)?;

    check(az.argc() == 0, 35)?;
    check(az.arg(0).is_none(), 36)?;

    check(az.env_count() == 5, 37)?;
    check(az.env(b"COMPLEX") == Some(b"a=b=c"), 38)?;
    check(az.env(b"EMPTY_VAL") == Some(b""), 39)?;
    check(az.env(b"BARE_KEY").is_none(), 40)?;
    check(az.env(b"SHADOW") == Some(b"found"), 40)?;
    check(az.env(b"").is_none(), 41)?;
    check(az.env(b"COMPLEX=a").is_none(), 42)?;
    check(az.env(b"COMPLEX\0a").is_none(), 42)?;

    // 2b. Safe-Rust soundness regression checks + env prefix collisions.
    verify_synthetic_soundness_and_env_prefixes()?;

    let bare = az.env_entry(2).ok_or(43)?;
    check(bare.key() == b"BARE_KEY" && bare.value().is_none(), 44)?;

    check(az.page_size() == 16384, 45)?;
    check(az.is_secure(), 46)?;
    check(az.startup_random().is_none(), 47)?;

    // 3. Malformed loader frames: inflated `argc` (early NULL) and invalid `AT_PAGESZ`.
    let mut frame_a = SyntheticStackFrame::<10>::new();
    let ma = frame_a
        .build(
            50,
            &[c"first", c"second"],
            &[c"K=V"],
            &[SyntheticAux::Int(AuxKey::PAGESZ, 6144)],
        )
        .ok_or(48)?;

    check(ma.argc() == 2, 48)?;
    check(ma.arg(1) == Some(b"second"), 49)?;
    check(ma.env(b"K") == Some(b"V"), 50)?;
    check(ma.page_size() == 4096, 51)?;

    // 4. Truncated `argc` (claims 1 while 3 non-null pointers precede NULL).
    let mut frame_b = SyntheticStackFrame::<9>::new();
    let mb = frame_b
        .build(1, &[c"first", c"second", c"third"], &[c"K=V"], &[])
        .ok_or(52)?;

    check(mb.argc() == 1, 52)?;
    check(mb.arg(0) == Some(b"first"), 53)?;
    check(mb.env(b"K") == Some(b"V"), 54)?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_synthetic_soundness_and_env_prefixes() -> Result<(), i32> {
    let mut bad_frame = SyntheticStackFrame::<8>::new();
    check(
        bad_frame
            .build(
                0,
                &[],
                &[],
                &[SyntheticAux::Int(AuxKey::RANDOM, 0xdead_beef)],
            )
            .is_none(),
        42,
    )?;

    check(
        bad_frame
            .build(
                0,
                &[],
                &[],
                &[SyntheticAux::Int(AuxKey::EXECFN, 0xdead_beef)],
            )
            .is_none(),
        42,
    )?;

    check(
        bad_frame
            .build(0, &[], &[], &[SyntheticAux::Int(AuxKey::NULL, 0)])
            .is_none(),
        42,
    )?;

    let rnd16 = *b"0123456789abcdef";
    let mut pframe = SyntheticStackFrame::<12>::new();
    let pargs = pframe
        .build(
            0,
            &[],
            &[c"FOOBAR=1", c"FOO", c"FOO=2"],
            &[SyntheticAux::Random(&rnd16)],
        )
        .ok_or(42)?;
    check(pargs.env(b"FOO") == Some(b"2"), 42)?;
    check(pargs.env(b"FOOBAR") == Some(b"1"), 42)?;
    check(pargs.env(b"FOOBA").is_none(), 42)?;
    check(pargs.env(b"FOOBARBAZ").is_none(), 42)?;
    check(pargs.aux_ptr(AuxKey::RANDOM) == Some(rnd16.as_ptr()), 42)?;
    Ok(())
}

// Deterministic property test: generates distinct synthetic ELF startup frames
// and verifies forward/reverse iteration, lookups, and auxv.
#[cfg(target_os = "linux")]
fn verify_property_frames(args: ProcessArgs) -> Result<(), i32> {
    let mut runner = carbyne_prop::PropRunner::new(args, "carbyne-sys", "startup_and_mem");
    let mut case_uid = 1000usize;

    runner
        .check("synthetic_elf_frames", 64, 16, |rng| {
            let arg_count = rng.range_usize(6);
            let env_count = rng.range_usize(6);
            let page_shift = 12 + rng.range_usize(5);
            let page_sz = 1usize << page_shift;

            let mut rnd = [0u8; 16];
            rng.fill_bytes(&mut rnd);

            let mut arg_bufs = [[0u8; 32]; 6];
            for s_buf in arg_bufs.iter_mut().take(arg_count) {
                let len = rng.range_usize(20);
                for dst_byte in s_buf.iter_mut().take(len) {
                    *dst_byte = u8::try_from(rng.range_u32(254) + 1).unwrap_or(b'x');
                }

                s_buf[len] = 0;
            }

            let mut env_bufs = [[0u8; 32]; 6];
            for (e, s_buf) in env_bufs.iter_mut().take(env_count).enumerate() {
                let vlen = rng.range_usize(16);
                s_buf[0] = b'E';
                s_buf[1] = b'0' + u8::try_from(e).unwrap_or(0);
                s_buf[2] = b'=';
                for dst_byte in s_buf.iter_mut().skip(3).take(vlen) {
                    *dst_byte = u8::try_from(rng.range_u32(254) + 1).unwrap_or(b'y');
                }

                s_buf[3 + vlen] = 0;
            }

            let mut argv_refs: [&CStr; 6] = [c""; 6];
            for (slot, buf) in argv_refs.iter_mut().zip(&arg_bufs).take(arg_count) {
                *slot = CStr::from_bytes_until_nul(buf).map_err(|_| 58)?;
            }

            let mut envp_refs: [&CStr; 6] = [c""; 6];
            for (slot, buf) in envp_refs.iter_mut().zip(&env_bufs).take(env_count) {
                *slot = CStr::from_bytes_until_nul(buf).map_err(|_| 59)?;
            }

            let uid = case_uid;
            case_uid += 1;
            let auxv = [
                SyntheticAux::Int(AuxKey::PAGESZ, page_sz),
                SyntheticAux::Random(&rnd),
                SyntheticAux::Int(AuxKey::UID, uid),
                SyntheticAux::ExecFn(c"/bin/carbyne_prop"),
            ];

            let mut frame = SyntheticStackFrame::<40>::new();
            let parsed = frame
                .build(
                    arg_count,
                    &argv_refs[..arg_count],
                    &envp_refs[..env_count],
                    &auxv,
                )
                .ok_or(60)?;

            check(parsed.argc() == arg_count, 60)?;
            check(parsed.env_count() == env_count, 61)?;
            check(parsed.page_size() == page_sz, 62)?;
            check(parsed.aux_value(AuxKey::UID) == Some(uid), 63)?;
            check(parsed.startup_random() == Some(&rnd), 64)?;
            check(parsed.executable_path() == Some(b"/bin/carbyne_prop"), 64)?;
            check(parsed.aux_entries().len() == 4, 65)?;

            let mut back_idx = arg_count;
            for item in parsed.args().rev() {
                back_idx -= 1;
                check(parsed.arg(back_idx) == Some(item), 66)?;
            }

            check(back_idx == 0, 67)?;

            for e in 0..env_count {
                let key = [b'E', b'0' + u8::try_from(e).unwrap_or(0)];
                let val = parsed.env(&key).ok_or(68)?;
                let entry = parsed.env_entry(e).ok_or(69)?;
                check(entry.key() == key && entry.value() == Some(val), 70)?;
            }
            Ok::<(), i32>(())
        })
        .map_err(|_| 71)
}

#[allow(clippy::too_many_lines)]
fn verify_mem_routines() -> Result<(), i32> {
    let mut src = [0u8; 260];
    let mut dst = [0u8; 260];

    for (idx, b) in src.iter_mut().enumerate() {
        *b = u8::try_from((idx * 37 + 11) & 0xff).unwrap_or(0);
    }

    // Zero-length, unaligned, and odd-sized non-overlapping copies.
    check(
        carbyne_sys::mem::copy_nonoverlapping(&mut dst[..0], &src[..0]) == 0,
        79,
    )?;

    let copied = carbyne_sys::mem::copy_nonoverlapping(&mut dst[3..254], &src[1..252]);
    check(copied == 251 && dst[3..254] == src[1..252], 80)?;

    // Overlapping `memmove`: backward (`dst > src`), forward (`dst < src`), and self (`dst == src`).
    let mut buf = [0u8; 128];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    check(carbyne_sys::mem::copy_within(&mut buf, 0, 7, 96), 81)?;

    for (i, &val) in buf.iter().skip(7).take(96).enumerate() {
        check(val == u8::try_from(i).unwrap_or(0), 81)?;
    }

    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    check(carbyne_sys::mem::copy_within(&mut buf, 5, 0, 100), 82)?;

    for (i, &val) in buf.iter().take(100).enumerate() {
        check(val == u8::try_from(i + 5).unwrap_or(0), 82)?;
    }

    check(carbyne_sys::mem::copy_within(&mut buf, 0, 0, 64), 83)?;
    check(buf[0] == 5 && buf[99] == 104, 83)?;
    let before = buf;
    check(carbyne_sys::mem::copy_within(&mut buf, 128, 128, 0), 83)?;
    for (from, to, len) in [
        (100, 0, 64),
        (0, 65, 64),
        (129, 0, 0),
        (0, usize::MAX, 1),
        (1, 0, usize::MAX),
    ] {
        check(!carbyne_sys::mem::copy_within(&mut buf, from, to, len), 83)?;
    }
    check(buf == before, 83)?;

    // `fill` truncates negative and >255 integers to low 8 bits.
    carbyne_sys::mem::fill(&mut buf[2..70], -1);
    carbyne_sys::mem::fill(&mut buf[70..90], 0x1ab);

    check(buf[2..70].iter().all(|&b| b == 0xff), 84)?;
    check(buf[70..90].iter().all(|&b| b == 0xab), 85)?;

    // `compare` uses unsigned byte comparison (`0x80 > 0x7f`) and breaks prefix ties by length.
    let hi = [0x01u8, 0x80, 0x00];
    let lo = [0x01u8, 0x7f, 0xff];

    let cmp_pos = carbyne_sys::mem::compare(&hi, &lo);
    let cmp_neg = carbyne_sys::mem::compare(&lo, &hi);
    let cmp_eq = carbyne_sys::mem::compare(&hi, &hi);
    let cmp_zero = carbyne_sys::mem::compare(&[], &[]);

    check(
        cmp_pos > 0 && cmp_neg < 0 && cmp_eq == 0 && cmp_zero == 0,
        86,
    )?;

    check(carbyne_sys::mem::compare(b"abc", b"") > 0, 86)?;
    check(carbyne_sys::mem::compare(b"", b"abc") < 0, 86)?;
    check(carbyne_sys::mem::compare(b"abc", b"abcdef") < 0, 86)?;
    check(carbyne_sys::mem::compare(b"abcdef", b"abc") > 0, 86)?;

    // `c_str_len` on empty and non-empty strings.
    let empty_c = c"";
    let long_c = c"carbyne freestanding string length check";

    let len0 = carbyne_sys::mem::c_str_len(empty_c);
    let len1 = carbyne_sys::mem::c_str_len(long_c);

    check(len0 == 0 && len1 == long_c.count_bytes(), 87)?;

    // Exhaustive chunk-boundary & unaligned-offset verification for `copy_nonoverlapping`,
    // `copy_within` (forward & backward with 1..=17 byte overlaps), `fill`, and `compare`.
    let mut a = [0u8; 96];
    let mut b = [0u8; 96];
    let mut reference = [0u8; 96];
    for (i, byte) in reference.iter_mut().enumerate() {
        *byte = u8::try_from((i * 29 + 3) & 0xff).unwrap_or(0);
    }

    #[cfg(miri)]
    let mem_lens: &[usize] = &[0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 64, 65];
    #[cfg(not(miri))]
    let mem_lens: &[usize] = &[
        0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 47, 48, 63, 64, 65,
    ];

    #[cfg(miri)]
    let mem_offs: &[usize] = &[0, 1, 7, 15];
    #[cfg(not(miri))]
    let mem_offs: &[usize] = &[0, 1, 3, 7, 15];

    #[cfg(miri)]
    let mem_shifts: &[usize] = &[1, 8, 16, 17];
    #[cfg(not(miri))]
    let mem_shifts: &[usize] = &[1, 7, 8, 15, 16, 17];

    for &len in mem_lens {
        for &off in mem_offs {
            for (i, byte) in a.iter_mut().enumerate() {
                *byte = u8::try_from((i * 13 + len + off) & 0xff).unwrap_or(0);
            }

            carbyne_sys::mem::fill(&mut b, 0xee);
            let copied_n =
                carbyne_sys::mem::copy_nonoverlapping(&mut b[off..off + len], &a[off..off + len]);
            check(copied_n == len, 88)?;

            check(
                carbyne_sys::mem::compare(&a[off..off + len], &b[off..off + len]) == 0,
                89,
            )?;

            // Verify every mismatch position returns the exact unsigned byte difference.
            if len > 0 {
                for pos in [0usize, len / 2, len - 1] {
                    let orig = b[off + pos];
                    b[off + pos] = orig.wrapping_add(1);
                    let expected = i32::from(a[off + pos]) - i32::from(b[off + pos]);

                    check(
                        carbyne_sys::mem::compare(&a[off..off + len], &b[off..off + len])
                            == expected,
                        90,
                    )?;

                    b[off + pos] = orig;
                }
            }
        }

        // Overlapping backward & forward `copy_within` across shift boundaries.
        for &shift in mem_shifts {
            if len + shift <= a.len() {
                a = reference;
                check(carbyne_sys::mem::copy_within(&mut a, 0, shift, len), 91)?;
                check(a[shift..shift + len] == reference[..len], 92)?;

                a = reference;
                check(carbyne_sys::mem::copy_within(&mut a, shift, 0, len), 93)?;
                check(a[..len] == reference[shift..shift + len], 94)?;
            }
        }
    }

    Ok(())
}

fn verify_provenance_memmove() -> Result<(), i32> {
    let targets = [10u64, 20, 30, 40, 50, 60, 70, 80];
    let init_items = [
        PaddedRef {
            tag: 0,
            ptr: &targets[0],
            tail: 100,
        },
        PaddedRef {
            tag: 1,
            ptr: &targets[1],
            tail: 101,
        },
        PaddedRef {
            tag: 2,
            ptr: &targets[2],
            tail: 102,
        },
        PaddedRef {
            tag: 3,
            ptr: &targets[3],
            tail: 103,
        },
        PaddedRef {
            tag: 4,
            ptr: &targets[4],
            tail: 104,
        },
        PaddedRef {
            tag: 5,
            ptr: &targets[5],
            tail: 105,
        },
        PaddedRef {
            tag: 6,
            ptr: &targets[6],
            tail: 106,
        },
        PaddedRef {
            tag: 7,
            ptr: &targets[7],
            tail: 107,
        },
    ];

    for count in 0..=5usize {
        for shift in 1..=2usize {
            let mut work = init_items;
            check(
                carbyne_sys::mem::copy_elements_within(&mut work, 0, shift, count),
                95,
            )?;

            for i in 0..count {
                let item = work[shift + i];
                check(
                    item.tag == init_items[i].tag
                        && *item.ptr == targets[i]
                        && item.tail == init_items[i].tail,
                    96,
                )?;
            }

            work = init_items;
            check(
                carbyne_sys::mem::copy_elements_within(&mut work, shift, 0, count),
                97,
            )?;

            for i in 0..count {
                let item = work[i];
                check(
                    item.tag == init_items[shift + i].tag
                        && *item.ptr == targets[shift + i]
                        && item.tail == init_items[shift + i].tail,
                    98,
                )?;
            }
        }
    }

    Ok(())
}

fn verify_simd_boundaries() -> Result<(), i32> {
    let mut cbuf = AlignedBuf([b'x'; 256]);

    #[cfg(miri)]
    let offsets: &[usize] = &[0, 1, 15, 16, 31, 63];
    #[cfg(not(miri))]
    let offsets: &[usize] = &[
        0, 1, 2, 3, 7, 8, 14, 15, 16, 17, 23, 31, 32, 33, 47, 48, 49, 62, 63,
    ];

    #[cfg(miri)]
    let lengths: &[usize] = &[0, 1, 15, 16, 17, 31, 32, 64, 65, 128];
    #[cfg(not(miri))]
    let lengths: &[usize] = &[
        0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 79, 80, 95, 96, 127, 128,
        129, 140,
    ];

    for &off in offsets {
        for &len in lengths {
            for i in 0..len {
                cbuf.0[off + i] = match i & 3 {
                    0 => 0x01,
                    1 => 0x80,
                    2 => 0xff,
                    _ => b'A',
                };
            }

            cbuf.0[off + len] = 0;
            let cstr = CStr::from_bytes_until_nul(&cbuf.0[off..]).map_err(|_| 99)?;
            check(carbyne_sys::mem::c_str_len(cstr) == len, 100)?;
            cbuf.0[off + len] = b'x';
        }
    }

    let s1 = [0x7fu8; 160];
    let mut s2 = [0x7fu8; 160];
    for &len in &[16usize, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129] {
        #[cfg(miri)]
        let step = 15usize;
        #[cfg(not(miri))]
        let step = 1usize;

        let mut pos = 0usize;
        while pos < len {
            s2[pos] = 0x80;
            check(
                carbyne_sys::mem::compare(&s1[1..=len], &s2[1..=len])
                    == if pos == 0 { 0 } else { -1 },
                101,
            )?;

            check(carbyne_sys::mem::compare(&s1[..len], &s2[..len]) == -1, 102)?;
            check(carbyne_sys::mem::compare(&s2[..len], &s1[..len]) == 1, 103)?;
            s2[pos] = 0x7e;
            check(carbyne_sys::mem::compare(&s1[..len], &s2[..len]) == 1, 104)?;
            s2[pos] = 0x7f;
            pos += step;
        }
    }

    // Exercise `find_byte`, `split_cstr_prefix`, `copy_nonoverlapping`, and `fill` across
    // 0..=2100 byte size tiers (33..=64 and 65..=2048 SIMD fast paths + >2048 ERMS).
    let mut big_src = [0u8; 2112];
    let mut big_dst = [0u8; 2112];
    let fill_5a = [0x5au8; 2112];

    for (i, b) in big_src.iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *b = ((i.wrapping_mul(37).wrapping_add(1)) as u8) | 1;
        }
    }

    #[cfg(miri)]
    let big_sizes: &[usize] = &[0, 1, 15, 16, 32, 33, 64, 65, 128, 2048, 2049, 2100];
    #[cfg(not(miri))]
    let big_sizes: &[usize] = &[
        0, 1, 15, 16, 31, 32, 33, 48, 63, 64, 65, 127, 128, 129, 255, 513, 2048, 2049, 2100,
    ];

    for &n in big_sizes {
        carbyne_sys::mem::fill(&mut big_dst[..n], 0x5a);
        check(big_dst[..n] == fill_5a[..n], 105)?;
        check(
            carbyne_sys::mem::copy_nonoverlapping(&mut big_dst[..n], &big_src[..n]) == n,
            106,
        )?;

        check(
            carbyne_sys::mem::compare(&big_dst[..n], &big_src[..n]) == 0,
            107,
        )?;

        check(carbyne_sys::mem::find_byte(&big_dst[..n], 0).is_none(), 108)?;
        if n > 0 {
            let hit = n / 2;
            big_dst[hit] = 0;
            let (cs, suffix) = carbyne_sys::mem::split_cstr_prefix(&big_dst[..n]).ok_or(109)?;

            check(
                cs.to_bytes().len() == hit && suffix.len() == n - hit - 1,
                110,
            )?;

            big_dst[hit] = big_src[hit];
        }
    }

    Ok(())
}

fn verify_zeroize() -> Result<(), i32> {
    // Exercise unaligned prefix, aligned u64 body, and unaligned suffix for `zeroize_bytes`.
    let mut raw = [0xA5u8; 73];
    for start in [0usize, 1, 3, 7, 8] {
        for len in [0usize, 1, 7, 8, 9, 15, 16, 31, 32, 64] {
            if start + len > raw.len() {
                continue;
            }

            raw.fill(0xA5);
            carbyne_sys::mem::zeroize_bytes(&mut raw[start..start + len]);
            check(raw[..start].iter().all(|&b| b == 0xA5), 111)?;
            check(raw[start..start + len].iter().all(|&b| b == 0), 112)?;
            check(raw[start + len..].iter().all(|&b| b == 0xA5), 113)?;
        }
    }

    // `zeroize_uninit` must scrub uninitialized + initialized backing memory without UB under Miri.
    let mut uninit_buf = [core::mem::MaybeUninit::<u8>::uninit(); 37];
    let _ = uninit_buf[0].write(0xFE);
    let _ = uninit_buf[36].write(0xED);
    let cleared = carbyne_sys::mem::zeroize_uninit(&mut uninit_buf);
    check(cleared.len() == 37 && cleared.iter().all(|&b| b == 0), 114)?;

    // `zeroize_slice` and `zeroize_val` on typed values.
    let mut words = [0xDEAD_BEEF_CAFE_BABEu64; 5];
    carbyne_sys::mem::zeroize_slice(&mut words, 0);
    check(words == [0u64; 5], 115)?;

    let mut scalar = 0x1234_5678u32;
    carbyne_sys::mem::zeroize_val(&mut scalar, 0);
    check(scalar == 0, 116)?;

    Ok(())
}

fn verify_os_error_and_contract(args: ProcessArgs) -> Result<(), i32> {
    use carbyne_sys::os;

    check(size_of::<OsError>() == 8, 120)?;
    check(size_of::<Result<u32, OsError>>() == 8, 121)?;

    // Every defined Linux errno in 1..=133 (41 and 58 are unassigned in asm-generic/errno.h)
    // must map to a concrete non-`Other` `ErrorKind`.
    for code in 1..=133i32 {
        if code == 41 || code == 58 {
            continue;
        }

        let err = OsError::from_linux(code);
        check(err.space() == CodeSpace::Linux, 122)?;
        check(err.code() == code.cast_unsigned(), 123)?;
        check(err.kind() != ErrorKind::Other, 124)?;
    }

    // Every Darwin errno in 1..=107 (including XNU 15.4+ ENOTCAPABLE = 107) must classify cleanly.
    for code in 1..=107i32 {
        let err = OsError::from_darwin(code);
        check(err.space() == CodeSpace::Darwin, 125)?;
        check(err.code() == code.cast_unsigned(), 126)?;
        check(err.kind() != ErrorKind::Other, 127)?;
    }

    check(
        os::error::classify_darwin(107) == ErrorKind::NotCapable,
        128,
    )?;
    check(
        OsError::from_linux_with_kind(18, ErrorKind::NotCapable).kind() == ErrorKind::NotCapable,
        129,
    )?;
    check(os::error::classify_linux(9999) == ErrorKind::Other, 130)?;
    check(os::error::classify_darwin(9999) == ErrorKind::Other, 131)?;

    let sim_err = OsError::sim(ErrorKind::Io, 42);
    check(
        sim_err.kind() == ErrorKind::Io
            && sim_err.space() == CodeSpace::Sim
            && sim_err.code() == 42,
        132,
    )?;

    let carbyne_err = OsError::carbyne(ErrorKind::InvalidInput, 7);
    check(
        carbyne_err.kind() == ErrorKind::InvalidInput
            && carbyne_err.space() == CodeSpace::Carbyne
            && carbyne_err.code() == 7,
        133,
    )?;

    // LeafName confinement validation.
    check(os::fs::LeafName::from_cstr(c"").is_none(), 134)?;
    check(os::fs::LeafName::from_cstr(c".").is_none(), 135)?;
    check(os::fs::LeafName::from_cstr(c"..").is_none(), 136)?;
    check(os::fs::LeafName::from_cstr(c"a/b").is_none(), 137)?;
    check(os::fs::LeafName::from_cstr(c"/etc").is_none(), 138)?;
    check(os::fs::LeafName::from_cstr(c"wal.log").is_some(), 139)?;

    // FileStat wire round-trip.
    let st = os::fs::FileStat {
        size: 4096,
        blocks: 8,
        blksize: 4096,
        mode: 0o100_644,
        nlink: 1,
        uid: 501,
        gid: 20,
        ino: 9999,
        dev: 17,
        kind: os::fs::FileKind::Regular,
        mtime_sec: 1_700_000_000,
        mtime_nsec: 123_456_789,
        atime_sec: 1_700_000_001,
        atime_nsec: 1,
        ctime_sec: 1_700_000_002,
        ctime_nsec: 2,
    };
    let mut wire = [0u8; os::fs::FILE_STAT_WIRE_BYTES];
    check(
        st.encode_wire(&mut wire) == Some(os::fs::FILE_STAT_WIRE_BYTES),
        140,
    )?;
    check(os::fs::FileStat::decode_wire(&wire) == Some(st), 141)?;

    // Clocks: Monotonic, Boot, Wall.
    let src = os::time::OsClockSource::from_args(args);
    let m0 = src
        .now_nanos(os::time::ClockId::Monotonic)
        .map_err(|_| 142)?;
    let b0 = src.now_nanos(os::time::ClockId::Boot).map_err(|_| 143)?;
    let w0 = src.now_nanos(os::time::ClockId::Wall).map_err(|_| 144)?;
    check(m0 > 0 && b0 > 0 && w0 > 0, 145)?;

    // Wait/wake edge cases (timeout == 0 handled in user space, uncontended wake -> Ok(0)).
    let word = core::sync::atomic::AtomicU32::new(7);
    let t0 = os::wait::wait_on_u32(&word, 7, Some(0));
    check(matches!(t0, Err(e) if e.kind() == ErrorKind::TimedOut), 146)?;
    check(os::wait::wait_on_u32(&word, 8, None).is_ok(), 147)?;
    #[cfg(not(miri))]
    {
        check(os::wait::wake_one(&word) == Ok(0), 148)?;
        check(os::wait::wake_all(&word) == Ok(0), 149)?;
    }

    // Embedded attach (includes Darwin O_RESOLVE_BENEATH self-test).
    #[cfg(not(miri))]
    {
        os::embed::attach().map_err(|_| 150)?;
        let topo = os::topology::discover(os::topology::TopologyConfig::physical_cores_only());
        check(topo.num_shards() >= 1 && topo.performance_cores() >= 1, 151)?;
    }

    Ok(())
}

#[cfg(not(miri))]
#[allow(unsafe_code)]
fn verify_large_mem_thresholds() -> Result<(), i32> {
    use carbyne_sys::os::mem::{MemProt, reserve, unmap};

    const LEN: usize = 256 * 1024;
    let src_nn = reserve(LEN, MemProt::READ_WRITE).map_err(|_| 152)?;
    let dst_nn = reserve(LEN, MemProt::READ_WRITE).map_err(|_| 153)?;

    let res = (|| -> Result<(), i32> {
        // SAFETY: Both `reserve` regions are uniquely owned and valid for `LEN` bytes.
        let src = unsafe { core::slice::from_raw_parts_mut(src_nn.as_ptr(), LEN) };
        // SAFETY: Same.
        let dst = unsafe { core::slice::from_raw_parts_mut(dst_nn.as_ptr(), LEN) };

        for (i, b) in src.iter_mut().enumerate() {
            *b = u8::try_from((i.wrapping_mul(31).wrapping_add(7)) & 0xff).unwrap_or(0);
        }

        let sizes = [
            32usize, 63, 64, 65, 95, 96, 97, 127, 128, 129, 255, 256, 257, 65_535, 65_536, 65_537,
            65_600, 131_071, 131_072, 131_073, 131_201,
        ];
        let offsets = [0usize, 1, 15, 16, 31, 63, 64, 65, 127];

        for &n in &sizes {
            for &off in &offsets {
                let start = 128 + off;
                let end = start + n;
                dst[start - 1] = 0xAA;
                dst[end] = 0x55;
                dst[start] = 0xCC;
                dst[end - 1] = 0xCC;

                let dst_ptr = dst[start..end].as_mut_ptr();
                let src_ptr = src[start..end].as_ptr();
                // SAFETY: `[start..end]` is strictly within `LEN` and non-overlapping.
                let ret_cp =
                    unsafe { carbyne_sys::mem::copy_nonoverlapping_bytes(dst_ptr, src_ptr, n) };
                check(ret_cp == dst_ptr, 154)?;
                check(dst[start - 1] == 0xAA && dst[end] == 0x55, 154)?;
                check(dst[start..end] == src[start..end], 155)?;

                let fill_ptr = dst[start..end].as_mut_ptr();
                // SAFETY: `[start..end]` is strictly within `LEN`.
                let ret_fill = unsafe { carbyne_sys::mem::fill_bytes(fill_ptr, 0x3C, n) };
                check(ret_fill == fill_ptr, 156)?;
                check(dst[start - 1] == 0xAA && dst[end] == 0x55, 156)?;
                check(dst[start..end].iter().all(|&b| b == 0x3C), 157)?;
            }
        }
        Ok(())
    })();

    // SAFETY: Matches `reserve(LEN, ...)`.
    let _ = unsafe { unmap(dst_nn, LEN) };
    // SAFETY: Matches `reserve(LEN, ...)`.
    let _ = unsafe { unmap(src_nn, LEN) };
    res
}

fn run(args: ProcessArgs) -> Result<(), i32> {
    verify_live_args(args)?;
    #[cfg(target_os = "linux")]
    verify_edge_case_frames()?;
    #[cfg(target_os = "linux")]
    verify_property_frames(args)?;
    verify_os_error_and_contract(args)?;
    verify_mem_routines()?;
    verify_provenance_memmove()?;
    verify_simd_boundaries()?;
    #[cfg(not(miri))]
    verify_large_mem_thresholds()?;
    verify_zeroize()?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"startup_and_mem ok\n");
            0
        }
        Err(code) => code,
    }
}
