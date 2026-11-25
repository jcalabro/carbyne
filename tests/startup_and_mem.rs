#![no_std]
#![no_main]
#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::ptr;
use rcore::{AuxKey, ProcessArgs};

rcore::entry!(main);

struct StaticBuf<T>(UnsafeCell<T>);

// SAFETY: Tests run single-threaded sequentially inside `main`.
unsafe impl<T> Sync for StaticBuf<T> {}

static ALIGNED_DUMMY: [usize; 4] = [0, 0, 0, 0];
static ARGC_ZERO_FRAME: StaticBuf<[*const u8; 12]> = StaticBuf(UnsafeCell::new([ptr::null(); 12]));
static MALFORMED_INFLATED: StaticBuf<[*const u8; 10]> =
    StaticBuf(UnsafeCell::new([ptr::null(); 10]));
static MALFORMED_TRUNCATED: StaticBuf<[*const u8; 9]> =
    StaticBuf(UnsafeCell::new([ptr::null(); 9]));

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
    const E0: *const u8 = c"COMPLEX=a=b=c".as_ptr().cast::<u8>();
    const E1: *const u8 = c"EMPTY_VAL=".as_ptr().cast::<u8>();
    const E2: *const u8 = c"BARE_KEY".as_ptr().cast::<u8>();

    const A0: *const u8 = c"first".as_ptr().cast::<u8>();
    const A1: *const u8 = c"second".as_ptr().cast::<u8>();
    const A2: *const u8 = c"third".as_ptr().cast::<u8>();

    const EV: *const u8 = c"K=V".as_ptr().cast::<u8>();

    // 1. Null and misaligned initial stack pointers return empty `ProcessArgs` safely.
    // SAFETY: Null pointer is explicitly handled by `from_raw_stack`.
    let null_args = unsafe { ProcessArgs::from_raw_stack(ptr::null()) };
    check(null_args.argc() == 0, 30)?;
    check(null_args.env_count() == 0, 31)?;
    check(null_args.page_size() == 4096, 32)?;
    check(!null_args.is_secure(), 33)?;

    for offset in 1..align_of::<usize>() {
        let unaligned = ALIGNED_DUMMY.as_ptr().wrapping_byte_add(offset);
        // SAFETY: Unaligned pointers are explicitly checked before dereferencing.
        let res = unsafe { ProcessArgs::from_raw_stack(unaligned) };
        check(res.argc() == 0 && res.env_count() == 0, 34)?;
    }

    // 2. `argc == 0` frame (Linux < 5.18 empty-argv `execve` layout).
    // SAFETY: Exclusive single-threaded initialization before immutable `'static` reads.
    let f0 = unsafe { &mut *ARGC_ZERO_FRAME.0.get() };
    *f0 = [
        ptr::without_provenance(0),
        ptr::null(),
        E0,
        E1,
        E2,
        ptr::null(),
        ptr::without_provenance(AuxKey::PAGESZ.as_raw()),
        ptr::without_provenance(16384),
        ptr::without_provenance(AuxKey::SECURE.as_raw()),
        ptr::without_provenance(1),
        ptr::without_provenance(AuxKey::NULL.as_raw()),
        ptr::null(),
    ];

    let sp0 = ARGC_ZERO_FRAME.0.get().cast::<usize>().cast_const();
    // SAFETY: `ARGC_ZERO_FRAME` is never mutated after initialization above.
    let az = unsafe { ProcessArgs::from_raw_stack(sp0) };

    check(az.argc() == 0, 35)?;
    check(az.arg(0).is_none(), 36)?;

    check(az.env_count() == 3, 37)?;
    check(az.env(b"COMPLEX") == Some(b"a=b=c"), 38)?;
    check(az.env(b"EMPTY_VAL") == Some(b""), 39)?;
    check(az.env(b"BARE_KEY").is_none(), 40)?;
    check(az.env(b"").is_none(), 41)?;
    check(az.env(b"COMPLEX=a").is_none(), 42)?;

    let bare = az.env_entry(2).ok_or(43)?;
    check(bare.key() == b"BARE_KEY" && bare.value().is_none(), 44)?;

    check(az.page_size() == 16384, 45)?;
    check(az.is_secure(), 46)?;
    check(az.random_bytes().is_none(), 47)?;

    // 3. Malformed loader frames: inflated `argc` (early NULL) and invalid `AT_PAGESZ`.
    // SAFETY: Exclusive single-threaded initialization before immutable `'static` reads.
    let fa = unsafe { &mut *MALFORMED_INFLATED.0.get() };
    *fa = [
        ptr::without_provenance(50),
        A0,
        A1,
        ptr::null(),
        EV,
        ptr::null(),
        ptr::without_provenance(AuxKey::PAGESZ.as_raw()),
        ptr::without_provenance(6144),
        ptr::without_provenance(AuxKey::NULL.as_raw()),
        ptr::null(),
    ];

    let spa = MALFORMED_INFLATED.0.get().cast::<usize>().cast_const();
    // SAFETY: `MALFORMED_INFLATED` is valid and immutable from here on.
    let ma = unsafe { ProcessArgs::from_raw_stack(spa) };

    check(ma.argc() == 2, 48)?;
    check(ma.arg(1) == Some(b"second"), 49)?;
    check(ma.env(b"K") == Some(b"V"), 50)?;
    check(ma.page_size() == 4096, 51)?;

    // 4. Truncated `argc` (claims 1 while 3 non-null pointers precede NULL).
    // SAFETY: Exclusive single-threaded initialization before immutable `'static` reads.
    let fb = unsafe { &mut *MALFORMED_TRUNCATED.0.get() };
    *fb = [
        ptr::without_provenance(1),
        A0,
        A1,
        A2,
        ptr::null(),
        EV,
        ptr::null(),
        ptr::without_provenance(AuxKey::NULL.as_raw()),
        ptr::null(),
    ];

    let spb = MALFORMED_TRUNCATED.0.get().cast::<usize>().cast_const();
    // SAFETY: `MALFORMED_TRUNCATED` is valid and immutable from here on.
    let mb = unsafe { ProcessArgs::from_raw_stack(spb) };

    check(mb.argc() == 1, 52)?;
    check(mb.arg(0) == Some(b"first"), 53)?;
    check(mb.env(b"K") == Some(b"V"), 54)?;

    Ok(())
}

// Deterministic property test: generates 64 distinct synthetic ELF startup frames
// from a xorshift64 PRNG and verifies forward/reverse iteration, lookups, and auxv.
const PROP_SEEDS: usize = 64;
const FRAME_SLOTS: usize = 40;

struct PropPool {
    frames: [[*const u8; FRAME_SLOTS]; PROP_SEEDS],
    strings: [[u8; 32]; PROP_SEEDS * 12],
    randoms: [[u8; 16]; PROP_SEEDS],
}

static PROP_POOL: StaticBuf<PropPool> = StaticBuf(UnsafeCell::new(PropPool {
    frames: [[ptr::null(); FRAME_SLOTS]; PROP_SEEDS],
    strings: [[0u8; 32]; PROP_SEEDS * 12],
    randoms: [[0u8; 16]; PROP_SEEDS],
}));

const fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;

    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;

    *state = x;
    x
}

fn init_property_pool(pool: &mut PropPool) {
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64;

    for case_idx in 0..PROP_SEEDS {
        let arg_count = usize::try_from(next_u64(&mut rng) % 6).unwrap_or(0);
        let env_count = usize::try_from(next_u64(&mut rng) % 6).unwrap_or(0);
        let page_shift = 12 + usize::try_from(next_u64(&mut rng) % 5).unwrap_or(0);
        let page_sz = 1usize << page_shift;
        let str_base = case_idx * 12;

        for r_byte in &mut pool.randoms[case_idx] {
            *r_byte = u8::try_from(next_u64(&mut rng) & 0xff).unwrap_or(1);
        }

        let mut slot = 1usize;
        pool.frames[case_idx][0] = ptr::without_provenance(arg_count);

        for a in 0..arg_count {
            let len = usize::try_from(next_u64(&mut rng) % 20).unwrap_or(0);
            {
                let s_buf = &mut pool.strings[str_base + a];
                for dst_byte in s_buf.iter_mut().take(len) {
                    *dst_byte = u8::try_from((next_u64(&mut rng) % 254) + 1).unwrap_or(b'x');
                }
                s_buf[len] = 0;
            }
            pool.frames[case_idx][slot] = pool.strings[str_base + a].as_ptr();
            slot += 1;
        }
        pool.frames[case_idx][slot] = ptr::null();
        slot += 1;

        for e in 0..env_count {
            let vlen = usize::try_from(next_u64(&mut rng) % 16).unwrap_or(0);
            {
                let s_buf = &mut pool.strings[str_base + 6 + e];
                s_buf[0] = b'E';
                s_buf[1] = b'0' + u8::try_from(e).unwrap_or(0);
                s_buf[2] = b'=';
                for dst_byte in s_buf.iter_mut().skip(3).take(vlen) {
                    *dst_byte = u8::try_from((next_u64(&mut rng) % 254) + 1).unwrap_or(b'y');
                }
                s_buf[3 + vlen] = 0;
            }
            pool.frames[case_idx][slot] = pool.strings[str_base + 6 + e].as_ptr();
            slot += 1;
        }
        pool.frames[case_idx][slot] = ptr::null();
        slot += 1;

        let rnd_ptr = pool.randoms[case_idx].as_ptr();
        let frame = &mut pool.frames[case_idx];
        frame[slot] = ptr::without_provenance(AuxKey::PAGESZ.as_raw());
        frame[slot + 1] = ptr::without_provenance(page_sz);
        frame[slot + 2] = ptr::without_provenance(AuxKey::RANDOM.as_raw());
        frame[slot + 3] = rnd_ptr;
        frame[slot + 4] = ptr::without_provenance(AuxKey::UID.as_raw());
        frame[slot + 5] = ptr::without_provenance(1000 + case_idx);
        frame[slot + 6] = ptr::without_provenance(AuxKey::NULL.as_raw());
        frame[slot + 7] = ptr::null();
    }
}

fn verify_property_frames() -> Result<(), i32> {
    {
        // SAFETY: Exclusive initialization of `PROP_POOL` before any immutable `'static` reads;
        // `&mut PropPool` drops at the end of this block prior to creating `ProcessArgs`.
        let pool_mut = unsafe { &mut *PROP_POOL.0.get() };
        init_property_pool(pool_mut);
    }

    // SAFETY: `PROP_POOL` is completely frozen and immutable for `'static`.
    let pool_ref = unsafe { &*PROP_POOL.0.get() };

    let mut check_rng = 0x9e37_79b9_7f4a_7c15_u64;
    for (case_idx, frame) in pool_ref.frames.iter().enumerate() {
        let expected_argc = usize::try_from(next_u64(&mut check_rng) % 6).unwrap_or(0);
        let expected_envc = usize::try_from(next_u64(&mut check_rng) % 6).unwrap_or(0);
        let page_shift = 12 + usize::try_from(next_u64(&mut check_rng) % 5).unwrap_or(0);
        let expected_page_sz = 1usize << page_shift;

        let mut expected_rnd = [0u8; 16];
        for b in &mut expected_rnd {
            *b = u8::try_from(next_u64(&mut check_rng) & 0xff).unwrap_or(1);
        }

        for _ in 0..expected_argc {
            let len = usize::try_from(next_u64(&mut check_rng) % 20).unwrap_or(0);
            for _ in 0..len {
                let _ = next_u64(&mut check_rng);
            }
        }

        for _ in 0..expected_envc {
            let vlen = usize::try_from(next_u64(&mut check_rng) % 16).unwrap_or(0);
            for _ in 0..vlen {
                let _ = next_u64(&mut check_rng);
            }
        }

        let frame_sp = frame.as_ptr().cast::<usize>();
        // SAFETY: `frame_sp` points to a frozen `'static` synthetic ELF frame.
        let parsed = unsafe { ProcessArgs::from_raw_stack(frame_sp) };

        check(parsed.argc() == expected_argc, 60)?;
        check(parsed.env_count() == expected_envc, 61)?;
        check(parsed.page_size() == expected_page_sz, 62)?;
        check(parsed.aux_value(AuxKey::UID) == Some(1000 + case_idx), 63)?;
        check(parsed.random_bytes() == Some(&expected_rnd), 64)?;
        check(parsed.aux_entries().len() == 3, 65)?;

        let mut back_idx = expected_argc;
        for item in parsed.args().rev() {
            back_idx -= 1;
            check(parsed.arg(back_idx) == Some(item), 66)?;
        }
        check(back_idx == 0, 67)?;

        for e in 0..expected_envc {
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
    // SAFETY: Valid zero-length copy.
    let _ = unsafe { rcore::mem::copy_nonoverlapping_bytes(dst.as_mut_ptr(), src.as_ptr(), 0) };

    let dst_off = dst.as_mut_ptr().wrapping_add(3);
    let src_off = src.as_ptr().wrapping_add(1);
    // SAFETY: `dst[3..254]` and `src[1..252]` are valid and non-overlapping.
    let _ = unsafe { rcore::mem::copy_nonoverlapping_bytes(dst_off, src_off, 251) };
    check(dst[3..254] == src[1..252], 80)?;

    // Overlapping `memmove`: backward (`dst > src`), forward (`dst < src`), and self (`dst == src`).
    let mut buf = [0u8; 128];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    let back_dst = buf.as_mut_ptr().wrapping_add(7);
    let back_src = back_dst.wrapping_sub(7).cast_const();
    // SAFETY: `[0..96]` and `[7..103]` share provenance from `as_mut_ptr` within `buf[0..128]`.
    let _ = unsafe { rcore::mem::copy_overlapping_bytes(back_dst, back_src, 96) };

    for (i, &val) in buf.iter().skip(7).take(96).enumerate() {
        check(val == u8::try_from(i).unwrap_or(0), 81)?;
    }

    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }

    let fwd_dst = buf.as_mut_ptr();
    let fwd_src = fwd_dst.wrapping_add(5).cast_const();
    // SAFETY: `[5..105]` and `[0..100]` share mutable provenance within `buf[0..128]`.
    let _ = unsafe { rcore::mem::copy_overlapping_bytes(fwd_dst, fwd_src, 100) };

    for (i, &val) in buf.iter().take(100).enumerate() {
        check(val == u8::try_from(i + 5).unwrap_or(0), 82)?;
    }

    let self_dst = buf.as_mut_ptr();
    let self_src = self_dst.cast_const();
    // SAFETY: Valid pointer within `buf`.
    let _ = unsafe { rcore::mem::copy_overlapping_bytes(self_dst, self_src, 64) };
    check(buf[0] == 5 && buf[99] == 104, 83)?;

    // `fill_bytes` truncates negative and >255 integers to low 8 bits.
    let fill_a = buf.as_mut_ptr().wrapping_add(2);
    // SAFETY: `[2..70]` lies within `buf[0..128]`.
    let _ = unsafe { rcore::mem::fill_bytes(fill_a, -1, 68) };

    let fill_b = buf.as_mut_ptr().wrapping_add(70);
    // SAFETY: `[70..90]` lies within `buf[0..128]`.
    let _ = unsafe { rcore::mem::fill_bytes(fill_b, 0x1ab, 20) };

    check(buf[2..70].iter().all(|&b| b == 0xff), 84)?;
    check(buf[70..90].iter().all(|&b| b == 0xab), 85)?;

    // `compare_bytes` uses unsigned byte comparison (`0x80 > 0x7f`).
    let hi = [0x01u8, 0x80, 0x00];
    let lo = [0x01u8, 0x7f, 0xff];

    // SAFETY: Valid 3-byte arrays.
    let cmp_pos = unsafe { rcore::mem::compare_bytes(hi.as_ptr(), lo.as_ptr(), 3) };
    // SAFETY: Valid 3-byte arrays.
    let cmp_neg = unsafe { rcore::mem::compare_bytes(lo.as_ptr(), hi.as_ptr(), 3) };
    // SAFETY: Valid 3-byte arrays.
    let cmp_eq = unsafe { rcore::mem::compare_bytes(hi.as_ptr(), hi.as_ptr(), 3) };
    // SAFETY: Zero-length comparison.
    let cmp_zero = unsafe { rcore::mem::compare_bytes(hi.as_ptr(), lo.as_ptr(), 0) };

    check(
        cmp_pos > 0 && cmp_neg < 0 && cmp_eq == 0 && cmp_zero == 0,
        86,
    )?;

    // `c_string_len` on empty and non-empty strings.
    let empty_c = c"";
    let long_c = c"rcore freestanding string length check";

    // SAFETY: Valid C-string literal.
    let len0 = unsafe { rcore::mem::c_string_len(empty_c.as_ptr().cast::<u8>()) };
    // SAFETY: Valid C-string literal.
    let len1 = unsafe { rcore::mem::c_string_len(long_c.as_ptr().cast::<u8>()) };

    check(len0 == 0 && len1 == long_c.count_bytes(), 87)?;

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
