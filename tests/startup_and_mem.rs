#![no_std]
#![no_main]

use core::ffi::CStr;
use rcore::{AuxKey, ProcessArgs, SyntheticAux, SyntheticStackFrame};

rcore::entry!(main);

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

    if let Some(rnd) = proc_args.random_bytes() {
        check(rnd.len() == 16, 22)?;
    }

    if let Some(exec_path) = proc_args.executable_path() {
        check(!exec_path.is_empty(), 23)?;
    }

    Ok(())
}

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

    let bare = az.env_entry(2).ok_or(43)?;
    check(bare.key() == b"BARE_KEY" && bare.value().is_none(), 44)?;

    check(az.page_size() == 16384, 45)?;
    check(az.is_secure(), 46)?;
    check(az.random_bytes().is_none(), 47)?;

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

// Deterministic property test: generates 64 distinct synthetic ELF startup frames
// from a xorshift64 PRNG and verifies forward/reverse iteration, lookups, and auxv.
const PROP_SEEDS: usize = 64;

const fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;

    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;

    *state = x;
    x
}

fn verify_property_frames() -> Result<(), i32> {
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64;

    for case_idx in 0..PROP_SEEDS {
        let arg_count = usize::try_from(next_u64(&mut rng) % 6).unwrap_or(0);
        let env_count = usize::try_from(next_u64(&mut rng) % 6).unwrap_or(0);
        let page_shift = 12 + usize::try_from(next_u64(&mut rng) % 5).unwrap_or(0);
        let page_sz = 1usize << page_shift;

        let mut rnd = [0u8; 16];
        for b in &mut rnd {
            *b = u8::try_from(next_u64(&mut rng) & 0xff).unwrap_or(1);
        }

        let mut arg_bufs = [[0u8; 32]; 6];
        for s_buf in arg_bufs.iter_mut().take(arg_count) {
            let len = usize::try_from(next_u64(&mut rng) % 20).unwrap_or(0);
            for dst_byte in s_buf.iter_mut().take(len) {
                *dst_byte = u8::try_from((next_u64(&mut rng) % 254) + 1).unwrap_or(b'x');
            }
            s_buf[len] = 0;
        }

        let mut env_bufs = [[0u8; 32]; 6];
        for (e, s_buf) in env_bufs.iter_mut().take(env_count).enumerate() {
            let vlen = usize::try_from(next_u64(&mut rng) % 16).unwrap_or(0);
            s_buf[0] = b'E';
            s_buf[1] = b'0' + u8::try_from(e).unwrap_or(0);
            s_buf[2] = b'=';
            for dst_byte in s_buf.iter_mut().skip(3).take(vlen) {
                *dst_byte = u8::try_from((next_u64(&mut rng) % 254) + 1).unwrap_or(b'y');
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

        let auxv = [
            SyntheticAux::Int(AuxKey::PAGESZ, page_sz),
            SyntheticAux::Random(&rnd),
            SyntheticAux::Int(AuxKey::UID, 1000 + case_idx),
            SyntheticAux::ExecFn(c"/bin/rcore_prop"),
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
        check(parsed.aux_value(AuxKey::UID) == Some(1000 + case_idx), 63)?;
        check(parsed.random_bytes() == Some(&rnd), 64)?;
        check(parsed.executable_path() == Some(b"/bin/rcore_prop"), 64)?;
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
    }

    Ok(())
}

fn verify_mem_routines() -> Result<(), i32> {
    let mut src = [0u8; 260];
    let mut dst = [0u8; 260];

    for (idx, b) in src.iter_mut().enumerate() {
        *b = u8::try_from((idx * 37 + 11) & 0xff).unwrap_or(0);
    }

    // Zero-length, unaligned, and odd-sized non-overlapping copies.
    check(
        rcore::mem::copy_nonoverlapping(&mut dst[..0], &src[..0]) == 0,
        79,
    )?;

    let copied = rcore::mem::copy_nonoverlapping(&mut dst[3..254], &src[1..252]);
    check(copied == 251 && dst[3..254] == src[1..252], 80)?;

    // Overlapping `memmove`: backward (`dst > src`), forward (`dst < src`), and self (`dst == src`).
    let mut buf = [0u8; 128];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    check(rcore::mem::copy_within(&mut buf, 0, 7, 96), 81)?;

    for (i, &val) in buf.iter().skip(7).take(96).enumerate() {
        check(val == u8::try_from(i).unwrap_or(0), 81)?;
    }

    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    check(rcore::mem::copy_within(&mut buf, 5, 0, 100), 82)?;

    for (i, &val) in buf.iter().take(100).enumerate() {
        check(val == u8::try_from(i + 5).unwrap_or(0), 82)?;
    }

    check(rcore::mem::copy_within(&mut buf, 0, 0, 64), 83)?;
    check(buf[0] == 5 && buf[99] == 104, 83)?;
    check(!rcore::mem::copy_within(&mut buf, 100, 0, 64), 83)?;

    // `fill` truncates negative and >255 integers to low 8 bits.
    rcore::mem::fill(&mut buf[2..70], -1);
    rcore::mem::fill(&mut buf[70..90], 0x1ab);

    check(buf[2..70].iter().all(|&b| b == 0xff), 84)?;
    check(buf[70..90].iter().all(|&b| b == 0xab), 85)?;

    // `compare` uses unsigned byte comparison (`0x80 > 0x7f`).
    let hi = [0x01u8, 0x80, 0x00];
    let lo = [0x01u8, 0x7f, 0xff];

    let cmp_pos = rcore::mem::compare(&hi, &lo);
    let cmp_neg = rcore::mem::compare(&lo, &hi);
    let cmp_eq = rcore::mem::compare(&hi, &hi);
    let cmp_zero = rcore::mem::compare(&[], &[]);

    check(
        cmp_pos > 0 && cmp_neg < 0 && cmp_eq == 0 && cmp_zero == 0,
        86,
    )?;

    // `c_str_len` on empty and non-empty strings.
    let empty_c = c"";
    let long_c = c"rcore freestanding string length check";

    let len0 = rcore::mem::c_str_len(empty_c);
    let len1 = rcore::mem::c_str_len(long_c);

    check(len0 == 0 && len1 == long_c.count_bytes(), 87)?;

    // Exhaustive chunk-boundary & unaligned-offset verification for `copy_nonoverlapping`,
    // `copy_within` (forward & backward with 1..=17 byte overlaps), `fill`, and `compare`.
    let mut a = [0u8; 96];
    let mut b = [0u8; 96];

    for len in [
        0usize, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 47, 48, 63, 64, 65,
    ] {
        for off in [0usize, 1, 3, 7, 15] {
            for (i, byte) in a.iter_mut().enumerate() {
                *byte = u8::try_from((i * 13 + len + off) & 0xff).unwrap_or(0);
            }
            rcore::mem::fill(&mut b, 0xee);
            let copied_n =
                rcore::mem::copy_nonoverlapping(&mut b[off..off + len], &a[off..off + len]);
            check(copied_n == len, 88)?;
            check(
                rcore::mem::compare(&a[off..off + len], &b[off..off + len]) == 0,
                89,
            )?;

            // Verify every mismatch position returns the exact unsigned byte difference.
            if len > 0 {
                for pos in [0usize, len / 2, len - 1] {
                    let orig = b[off + pos];
                    b[off + pos] = orig.wrapping_add(1);
                    let expected = i32::from(a[off + pos]) - i32::from(b[off + pos]);
                    check(
                        rcore::mem::compare(&a[off..off + len], &b[off..off + len]) == expected,
                        90,
                    )?;
                    b[off + pos] = orig;
                }
            }
        }

        // Overlapping backward & forward `copy_within` across 1, 7, 8, 15, 16, 17 byte shifts.
        for shift in [1usize, 7, 8, 15, 16, 17] {
            if len + shift <= a.len() {
                for (i, byte) in a.iter_mut().enumerate() {
                    *byte = u8::try_from((i * 29 + 3) & 0xff).unwrap_or(0);
                }
                let reference = a;
                check(rcore::mem::copy_within(&mut a, 0, shift, len), 91)?;
                for i in 0..len {
                    check(a[shift + i] == reference[i], 92)?;
                }

                a = reference;
                check(rcore::mem::copy_within(&mut a, shift, 0, len), 93)?;
                for i in 0..len {
                    check(a[i] == reference[shift + i], 94)?;
                }
            }
        }
    }

    Ok(())
}

fn run(args: ProcessArgs) -> Result<(), i32> {
    verify_live_args(args)?;
    verify_edge_case_frames()?;
    verify_property_frames()?;
    verify_mem_routines()?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(args) {
        Ok(()) => {
            #[cfg(not(miri))]
            {
                let _ = rcore::write_stdout(b"startup_and_mem ok\n");
            }
            0
        }
        Err(code) => code,
    }
}
