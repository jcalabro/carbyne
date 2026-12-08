#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::hash::{BuildHasher, Hasher};

use carbyne_alloc::{Align, MemoryMap};
#[cfg(not(miri))]
use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, PrefaultPolicy};
use carbyne_hash::{
    Crc32, Crc32c, MaglevError, MaglevTable, SipBuildHasher13, SipBuildHasher24, Xxh3BuildHasher,
    Xxh3Hasher64, Xxh3Hasher128, crc32, crc32_combine, crc32_with_features, crc32c, crc32c_combine,
    crc32c_with_features, jump_hash, rendezvous_hash, siphash13, siphash24, xxh3_64,
    xxh3_64_with_features, xxh3_64_with_seed, xxh3_128, xxh3_128_with_features, xxh3_128_with_seed,
};
use carbyne_sys::{CpuFeatures, ProcessArgs};

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

/// Official xxHash sanity test buffer generator (`XSUM_fillTestBuffer`).
fn fill_xxh_sanity_buf(buf: &mut [u8]) {
    const PRIME32: u64 = 2_654_435_761;
    const PRIME64: u64 = 11_400_714_785_074_694_797;
    let mut byte_gen = PRIME32;

    for slot in buf.iter_mut() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *slot = (byte_gen >> 56) as u8;
        }

        byte_gen = byte_gen.wrapping_mul(PRIME64);
    }
}

struct XorShift(u64);

impl XorShift {
    const fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn test_crc_vectors_and_combine() -> Result<(), i32> {
    // Official CRC-32C (Castagnoli / RFC 3720) vectors
    check(crc32c(b"") == 0x0000_0000, 100)?;
    check(crc32c(b"123456789") == 0xE306_9283, 101)?;
    check(crc32c(&[0u8; 32]) == 0x8A91_36AA, 102)?;
    check(crc32c(&[0xFFu8; 32]) == 0x62A8_AB43, 103)?;

    let mut asc = [0u8; 32];
    let mut desc = [0u8; 32];
    for i in 0..32usize {
        #[allow(clippy::cast_possible_truncation)]
        {
            asc[i] = i as u8;
            desc[i] = (31 - i) as u8;
        }
    }

    check(crc32c(&asc) == 0x46DD_794E, 104)?;
    check(crc32c(&desc) == 0x113F_DB5C, 105)?;

    // Official CRC-32 (IEEE 802.3) vectors
    check(crc32(b"") == 0x0000_0000, 106)?;
    check(crc32(b"123456789") == 0xCBF4_3926, 107)?;

    // Dual-ISA bit-identity + combine + streaming across 0..=4200 bytes (covers 3x1024 SSE4.2 loop)
    let mut data = [0u8; 4200];
    fill_xxh_sanity_buf(&mut data);
    let max_len = if cfg!(miri) { 16 } else { data.len() };
    let cached = CpuFeatures::cached();

    let mut len = 0usize;
    while len <= max_len {
        let slice = &data[..len];
        let base_c = crc32c_with_features(0, slice, CpuFeatures::BASELINE);
        let fast_c = crc32c_with_features(0, slice, cached);
        check(base_c == fast_c, 110)?;

        let base_i = crc32_with_features(0, slice, CpuFeatures::BASELINE);
        let fast_i = crc32_with_features(0, slice, cached);
        check(base_i == fast_i, 111)?;

        // Split & combine check
        let split = len / 3;
        let c1 = crc32c(&slice[..split]);
        let c2 = crc32c(&slice[split..]);
        check(crc32c_combine(c1, c2, slice.len() - split) == fast_c, 112)?;

        let mut st_c = Crc32c::new();
        st_c.update(&slice[..split]);
        st_c.update(&slice[split..]);
        check(st_c.finalize() == fast_c, 113)?;

        let i1 = crc32(&slice[..split]);
        let i2 = crc32(&slice[split..]);
        check(crc32_combine(i1, i2, slice.len() - split) == fast_i, 114)?;

        let mut st_i = Crc32::new();
        st_i.update(&slice[..split]);
        st_i.update(&slice[split..]);
        check(st_i.finalize() == fast_i, 115)?;

        len += if len < 96 {
            1
        } else if len < 320 {
            17
        } else {
            211
        };
    }

    // Exact 12288-byte boundary (SSE4.2 3-way 4096-byte lane block size)
    if !cfg!(miri) {
        let mut big = [0u8; 13_000];
        fill_xxh_sanity_buf(&mut big);
        for exact in [12_287usize, 12_288, 12_289, 13_000] {
            let s = &big[..exact];
            check(
                crc32c_with_features(0, s, CpuFeatures::BASELINE) == crc32c(s),
                116,
            )?;
        }
    }

    Ok(())
}

fn test_siphash_vectors() -> Result<(), i32> {
    // Official SipHash-2-4 test vectors (key = 0x00..0x0f, message = 0x00..len-1)
    let k0 = u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]);
    let k1 = u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]);
    let mut msg = [0u8; 64];

    for (i, slot) in msg.iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *slot = i as u8;
        }
    }

    let expected_24: &[(usize, u64)] = &[
        (0, 0x726f_db47_dd0e_0e31),
        (1, 0x74f8_39c5_93dc_67fd),
        (2, 0x0d6c_8009_d9a9_4f5a),
        (7, 0xab02_00f5_8b01_d137),
        (8, 0x93f5_f579_9a93_2462),
        (15, 0xa129_ca61_49be_45e5),
        (16, 0x3f2a_cc7f_57c2_9bdb),
        (63, 0x958a_324c_eb06_4572),
    ];

    for &(len, exp) in expected_24 {
        check(siphash24(k0, k1, &msg[..len]) == exp, 200)?;

        // Streaming byte-by-byte equivalence
        let bh = SipBuildHasher24::new(k0, k1);
        let mut h = bh.build_hasher();
        for &b in &msg[..len] {
            h.write(&[b]);
        }

        check(h.finish() == exp, 201)?;
    }

    // Official SipHash-1-3 test vectors (key = 0x00..0x0f)
    let expected_13: &[(usize, u64)] = &[
        (0, 0xabac_0158_050f_c4dc),
        (1, 0xc9f4_9bf3_7d57_ca93),
        (15, 0xd320_d86d_2a51_9956),
        (63, 0x9d19_9062_b7bb_b3a8),
    ];

    for &(len, exp) in expected_13 {
        check(siphash13(k0, k1, &msg[..len]) == exp, 202)?;

        let bh = SipBuildHasher13::new(k0, k1);
        let mut h = bh.build_hasher();
        for &b in &msg[..len] {
            h.write(&[b]);
        }

        check(h.finish() == exp, 203)?;
    }

    Ok(())
}

fn test_xxh3_vectors_and_streaming() -> Result<(), i32> {
    const PRIME32_SEED: u64 = 2_654_435_761;
    const PRIME64_1_SEED: u64 = 0x9E37_79B1_85EB_CA8D;
    let mut buf = [0u8; 2400];
    fill_xxh_sanity_buf(&mut buf);

    // Official XXH3-64 sanity vectors (xxHash v0.8.2 xsum_sanity_check.c)
    let vectors_64: &[(usize, u64, u64)] = &[
        (0, 0, 0x2D06_8005_38D3_94C2),
        (0, PRIME64_1_SEED, 0xA8A6_B918_B2F0_364A),
        (1, 0, 0xC44B_DFF4_074E_ECDB),
        (1, PRIME64_1_SEED, 0x032B_E332_DD76_6EF8),
        (6, 0, 0x27B5_6A84_CD2D_7325),
        (6, PRIME64_1_SEED, 0x8458_9C11_6AB5_9AB9),
        (12, 0, 0xA713_DAF0_DFBB_77E7),
        (12, PRIME64_1_SEED, 0xE730_3E1B_2336_DE0E),
        (24, 0, 0xA3FE_70BF_9D35_10EB),
        (24, PRIME64_1_SEED, 0x850E_80FC_35BD_D690),
        (48, 0, 0x397D_A259_ECBA_1F11),
        (48, PRIME64_1_SEED, 0xADC2_CBAA_44AC_C616),
        (80, 0, 0xBCDE_FBBB_2C47_C90A),
        (80, PRIME64_1_SEED, 0xC6DD_0CB6_9953_2E73),
        (195, 0, 0xCD94_217E_E362_EC3A),
        (195, PRIME64_1_SEED, 0xBA68_003D_370C_B3D9),
        (403, 0, 0xCDEB_804D_65C6_DEA4),
        (403, PRIME64_1_SEED, 0x6259_F6EC_FD64_43FD),
        (512, 0, 0x617E_4959_9013_CB6B),
        (512, PRIME64_1_SEED, 0x3CE4_57DE_14C2_7708),
        (2048, 0, 0xDD59_E2C3_A5F0_38E0),
        (2048, PRIME64_1_SEED, 0x66F8_1670_669A_BABC),
    ];

    let cached = CpuFeatures::cached();
    for &(len, seed, expected) in vectors_64 {
        let slice = &buf[..len];
        let h_base = xxh3_64_with_features(slice, seed, CpuFeatures::BASELINE);
        let h_fast = xxh3_64_with_features(slice, seed, cached);
        check(h_base == expected, 300)?;
        check(h_fast == expected, 301)?;

        // Streaming matches one-shot
        let mut st = Xxh3Hasher64::with_seed(seed);
        st.update(slice);
        check(st.finalize() == expected, 302)?;
    }

    // Official XXH3-128 sanity vectors (xxHash v0.8.2 xsum_sanity_check.c)
    let vectors_128: &[(usize, u64, u64, u64)] = &[
        (0, 0, 0x6001_C324_468D_497F, 0x99AA_06D3_0147_98D8),
        (
            0,
            PRIME32_SEED,
            0x5444_F786_9C67_1AB0,
            0x9222_0AE5_5E14_AB50,
        ),
        (1, 0, 0xC44B_DFF4_074E_ECDB, 0xA6CD_5E93_9200_0F6A),
        (
            1,
            PRIME32_SEED,
            0xB53D_5557_E7F7_6F8D,
            0x89B9_9554_BA22_467C,
        ),
        (6, 0, 0x3E70_39BD_DA43_CFC6, 0x082A_FE0B_8162_D12A),
        (12, 0, 0x061A_1927_13F6_9AD9, 0x6E3E_FD8F_C780_2B18),
        (24, 0, 0x1E70_44D2_8B1B_901D, 0x0CE9_66E4_678D_3761),
    ];

    for &(len, seed, exp_lo, exp_hi) in vectors_128 {
        let expected = u128::from(exp_lo) | (u128::from(exp_hi) << 64);
        let slice = &buf[..len];
        let h_base = xxh3_128_with_features(slice, seed, CpuFeatures::BASELINE);
        let h_fast = xxh3_128_with_features(slice, seed, cached);
        check(h_base == expected, 310)?;
        check(h_fast == expected, 311)?;

        let mut st = Xxh3Hasher128::with_seed(seed);
        st.update(slice);
        check(st.finalize() == expected, 312)?;
    }

    // Algebraic XXH3 spec invariant: for all `len > 240`, `low64(XXH3_128(data, seed)) == XXH3_64(data, seed)`
    // and baseline vs hardware ISA vs streaming must be bit-identical across all lengths.
    #[cfg(miri)]
    let xxh3_lens: &[usize] = &[48, 241];
    #[cfg(not(miri))]
    let xxh3_lens: &[usize] = &[
        48, 80, 128, 129, 195, 240, 241, 403, 512, 1024, 2048, 2240, 2367,
    ];

    #[cfg(miri)]
    let xxh3_seeds: &[u64] = &[0u64];
    #[cfg(not(miri))]
    let xxh3_seeds: &[u64] = &[0u64, PRIME32_SEED, PRIME64_1_SEED];
    for &len in xxh3_lens {
        for &seed in xxh3_seeds {
            let slice = &buf[..len];
            let h128_base = xxh3_128_with_features(slice, seed, CpuFeatures::BASELINE);
            let h128_fast = xxh3_128_with_features(slice, seed, cached);
            check(h128_base == h128_fast, 313)?;

            if len > 240 {
                #[allow(clippy::cast_possible_truncation)]
                let lo64 = h128_fast as u64;
                check(lo64 == xxh3_64_with_seed(slice, seed), 314)?;
            }

            let mut st = Xxh3Hasher128::with_seed(seed);
            st.update(slice);
            check(st.finalize() == h128_fast, 315)?;
        }
    }

    // Randomized chunk-split streaming vs one-shot differential (covers all internal buffer paths)
    let mut rng = XorShift::new(0xDEAD_BEEF_CAFE_BABE);
    let trials = if cfg!(miri) { 1 } else { 400 };
    let max_fuzz_len = if cfg!(miri) { 32 } else { buf.len() };

    for t in 0..trials {
        #[allow(clippy::cast_possible_truncation)]
        let len = (rng.next_u64() as usize) % max_fuzz_len;
        let seed = if (t & 1) == 0 { 0 } else { rng.next_u64() };
        let slice = &buf[..len];

        let mut st64 = Xxh3Hasher64::with_seed(seed);
        let mut st128 = Xxh3Hasher128::with_seed(seed);
        let mut pos = 0usize;

        while pos < len {
            #[allow(clippy::cast_possible_truncation)]
            let step = ((rng.next_u64() as usize) % 300) + 1;
            let end = (pos + step).min(len);
            st64.update(&slice[pos..end]);
            st128.update(&slice[pos..end]);
            pos = end;
        }

        check(st64.finalize() == xxh3_64_with_seed(slice, seed), 320)?;
        check(st128.finalize() == xxh3_128_with_seed(slice, seed), 321)?;
    }

    // BuildHasher trait check
    let bh = Xxh3BuildHasher::new(0);
    let mut h = bh.build_hasher();
    h.write(b"hello world");
    check(h.finish() == xxh3_64(b"hello world"), 322)?;
    let _ = xxh3_128(b"hello world");

    Ok(())
}

fn test_consistent_hashing(args: &ProcessArgs) -> Result<(), i32> {
    // JumpHash bounds & minimal movement when adding a bucket
    check(jump_hash(12345, 0) == 0 && jump_hash(12345, 1) == 0, 400)?;
    let mut moved = 0usize;
    let samples = if cfg!(miri) { 24 } else { 10_000 };

    for k in 0..samples as u64 {
        let b10 = jump_hash(k, 10);
        let b11 = jump_hash(k, 11);
        check(b10 < 10 && b11 < 11, 401)?;

        if b10 != b11 {
            check(b11 == 10, 402)?;
            moved += 1;
        }
    }

    // ~1/11th of keys should move (allow generous tolerance for small miri sample)
    check(moved > 0 && moved < samples / 4, 403)?;

    // Rendezvous hash
    check(rendezvous_hash(42, &[]).is_none(), 404)?;
    let nodes = [100u64, 200, 300, 400, 500];
    let rend_samples = if cfg!(miri) { 16u64 } else { 200u64 };

    for k in 0..rend_samples {
        let idx = rendezvous_hash(k, &nodes).ok_or(405)?;
        check(idx < nodes.len(), 406)?;
    }

    // MaglevTable
    let mut map = MemoryMap::new(64 * 1024, args).map_err(|_| 407)?;
    let mut arena = map.arena();
    let mut scratch = arena.split(32 * 1024, Align::CACHE_LINE).map_err(|_| 408)?;

    check(
        MaglevTable::build_in(&mut arena, &mut scratch, &[], 97).is_err(),
        409,
    )?;

    check(
        matches!(
            MaglevTable::build_in(&mut arena, &mut scratch, &nodes, 100),
            Err(MaglevError::NotPrime)
        ),
        410,
    )?;

    let m_prime: usize = if cfg!(miri) { 17 } else { 251 };
    let scratch_before = scratch.remaining();
    let table =
        MaglevTable::build_in(&mut arena, &mut scratch, &nodes, m_prime).map_err(|_| 411)?;
    check(scratch.remaining() == scratch_before, 415)?;
    check(table.table_size() == m_prime, 412)?;
    let mut counts = [0u32; 5];

    for k in 0..(m_prime as u64) {
        let idx = table.lookup(k) as usize;
        check(idx < 5, 413)?;
        counts[idx] += 1;
    }

    let min_c = if cfg!(miri) { 2 } else { 45 };
    let max_c = if cfg!(miri) { 5 } else { 55 };
    for &c in &counts {
        check((min_c..=max_c).contains(&c), 414)?;
    }

    Ok(())
}

#[cfg(not(miri))]
fn test_simd_guard_pages(args: &ProcessArgs) -> Result<(), i32> {
    let mut cfg = MapConfig::for_args(args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    cfg.prefault = PrefaultPolicy::PopulateWrite;
    let mut map = MemoryMap::with_config(cfg.page_size, cfg).map_err(|_| 500)?;
    let mut arena = map.arena();
    let total = arena.remaining();
    let bytes = arena.alloc_zeroed::<u8>(total).map_err(|_| 501)?;
    fill_xxh_sanity_buf(bytes);

    // Place slice flush against trailing PROT_NONE guard page for every length 0..=300, 380..=520, and 1020..=1040.
    let cached = CpuFeatures::cached();
    for len in (0..=300usize).chain(380..=520usize).chain(1020..=1040usize) {
        let tail = &bytes[total - len..total];
        check(
            crc32c_with_features(0, tail, cached)
                == crc32c_with_features(0, tail, CpuFeatures::BASELINE),
            502,
        )?;

        check(
            crc32_with_features(0, tail, cached)
                == crc32_with_features(0, tail, CpuFeatures::BASELINE),
            503,
        )?;

        check(
            xxh3_64_with_features(tail, 0, cached)
                == xxh3_64_with_features(tail, 0, CpuFeatures::BASELINE),
            504,
        )?;

        check(
            xxh3_128_with_features(tail, 0, cached)
                == xxh3_128_with_features(tail, 0, CpuFeatures::BASELINE),
            505,
        )?;
    }

    Ok(())
}

fn test_adler32_xxh32_xxh64() -> Result<(), i32> {
    const PRIME32: u32 = 2_654_435_761;
    const PRIME64: u64 = 2_654_435_761;

    // Official RFC 1950 / zlib Adler-32 vectors
    check(carbyne_hash::adler32(b"") == 0x0000_0001, 600)?;
    check(carbyne_hash::adler32(b"Wikipedia") == 0x11E6_0398, 601)?;
    check(carbyne_hash::adler32(b"123456789") == 0x091E_01DE, 602)?;

    // Official Yann Collet xxHash sanity buffer vectors (PRIME = 2654435761)
    let mut buf = [0u8; 256];
    fill_xxh_sanity_buf(&mut buf);

    check(carbyne_hash::xxh32(&buf[..0], 0) == 0x02CC_5D05, 610)?;
    check(carbyne_hash::xxh32(&buf[..0], PRIME32) == 0x36B7_8AE7, 611)?;
    check(carbyne_hash::xxh32(&buf[..1], 0) == 0xCF65_B03E, 612)?;
    check(carbyne_hash::xxh32(&buf[..1], PRIME32) == 0xB454_5AA4, 613)?;
    check(carbyne_hash::xxh32(&buf[..14], 0) == 0x1208_E7E2, 614)?;
    check(carbyne_hash::xxh32(&buf[..14], PRIME32) == 0x6AF1_D1FE, 615)?;
    check(carbyne_hash::xxh32(&buf[..222], 0) == 0x5BD1_1DBD, 616)?;

    check(
        carbyne_hash::xxh32(&buf[..222], PRIME32) == 0x5880_3C5F,
        617,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..0], 0) == 0xEF46_DB37_51D8_E999,
        620,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..0], PRIME64) == 0xAC75_FDA2_929B_17EF,
        621,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..1], 0) == 0xE934_A84A_DB05_2768,
        622,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..1], PRIME64) == 0x5014_6076_43A9_B4C3,
        623,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..14], 0) == 0x8282_DCC4_994E_35C8,
        624,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..14], PRIME64) == 0xC3BD_6BF6_3DEB_6DF0,
        625,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..222], 0) == 0xB641_AE8C_B691_C174,
        626,
    )?;

    check(
        carbyne_hash::xxh64(&buf[..222], PRIME64) == 0x20CB_8AB7_AE10_C14A,
        627,
    )?;

    // Streaming equivalence across arbitrary split sizes
    for &split in &[1usize, 3, 7, 16, 31, 32, 63] {
        let mut a = carbyne_hash::Adler32::new();
        let mut h32 = carbyne_hash::Xxh32::new(PRIME32);
        let mut h64 = carbyne_hash::Xxh64::new(PRIME64);

        for chunk in buf[..222].chunks(split) {
            a.update(chunk);
            h32.update(chunk);
            h64.update(chunk);
        }

        check(a.finish() == carbyne_hash::adler32(&buf[..222]), 630)?;
        check(
            h32.finish() == carbyne_hash::xxh32(&buf[..222], PRIME32),
            631,
        )?;

        check(
            h64.finish() == carbyne_hash::xxh64(&buf[..222], PRIME64),
            632,
        )?;
    }

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_crc_vectors_and_combine()?;
    test_siphash_vectors()?;
    test_xxh3_vectors_and_streaming()?;
    test_adler32_xxh32_xxh64()?;
    test_consistent_hashing(args)?;
    #[cfg(not(miri))]
    test_simd_guard_pages(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"hash_suite ok\n");
            0
        }
        Err(code) => {
            let _ = carbyne_sys::write_stderr_all(b"hash_suite fail\n");
            code
        }
    }
}
