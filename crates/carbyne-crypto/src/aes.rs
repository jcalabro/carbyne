//! FIPS 197 AES-128 and AES-256 block ciphers and CTR mode.
//!
//! - Portable implementation uses 4-block `u64` bitslicing with the Boyar-Peralta algebraic
//!   S-box circuit (ZERO lookup tables, 100% cache-timing immune, zero `unsafe`).
//! - Hardware acceleration uses `AES-NI` (`x86_64`) and `ARMv8 AES` (`aarch64`) inside
//!   runtime-dispatched `.carbyne_isa` routines, verified bit-identical to the portable kernel.

use carbyne_sys::CpuFeatures;

use crate::secret::Zeroize;

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Bitsliced AES S-box (Boyar-Peralta 2010 / `BearSSL` `aes_ct64` circuit).
///
/// `q[0]` holds LSB (bit 0) and `q[7]` holds MSB (bit 7) across 64 independent bytes in parallel.
/// Zero lookup tables, zero branches.
#[inline]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
const fn bitsliced_sbox(q: &mut [u64; 8]) {
    // Boyar-Peralta defines x0 as MSB and x7 as LSB; reverse mapping from `q[7]..q[0]`.
    let x0 = q[7];
    let x1 = q[6];
    let x2 = q[5];
    let x3 = q[4];
    let x4 = q[3];
    let x5 = q[2];
    let x6 = q[1];
    let x7 = q[0];

    // Top linear transformation (GF(2^8) -> GF(((2^2)^2)^2)).
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Middle non-linear inversion in GF(((2^2)^2)^2).
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Bottom linear transformation + affine constant XOR (0x63 = bits 0, 1, 5, 6 -> s7, s6, s2, s1).
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

/// Constant-time single-word (`[u8; 4]`) `SubWord` using the bitsliced S-box (zero lookup tables).
#[inline]
fn sub_word_ct(w: [u8; 4]) -> [u8; 4] {
    let mut q = [0u64; 8];
    for (byte_idx, &b) in w.iter().enumerate() {
        for (bit, plane) in q.iter_mut().enumerate() {
            *plane |= u64::from((b >> bit) & 1) << byte_idx;
        }
    }

    bitsliced_sbox(&mut q);
    let mut out = [0u8; 4];
    for (byte_idx, slot) in out.iter_mut().enumerate() {
        let mut val = 0u8;
        for (bit, &plane) in q.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                val |= (((plane >> byte_idx) & 1) as u8) << bit;
            }
        }

        *slot = val;
    }

    out
}

/// Packs 4 AES blocks into 8 bit-planes (nibble `p` holds byte `p` of blocks `0..4`).
#[inline]
fn pack_4blocks(blocks: &[[u8; 16]; 4]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for (blk, block) in blocks.iter().enumerate() {
        for (pos, &b) in block.iter().enumerate() {
            let shift = pos * 4 + blk;
            q[0] |= u64::from(b & 1) << shift;
            q[1] |= u64::from((b >> 1) & 1) << shift;
            q[2] |= u64::from((b >> 2) & 1) << shift;
            q[3] |= u64::from((b >> 3) & 1) << shift;
            q[4] |= u64::from((b >> 4) & 1) << shift;
            q[5] |= u64::from((b >> 5) & 1) << shift;
            q[6] |= u64::from((b >> 6) & 1) << shift;
            q[7] |= u64::from((b >> 7) & 1) << shift;
        }
    }

    q
}

/// Unpacks 8 bit-planes back into 4 AES blocks.
#[inline]
#[allow(clippy::cast_possible_truncation)]
fn unpack_4blocks(q: &[u64; 8]) -> [[u8; 16]; 4] {
    let mut blocks = [[0u8; 16]; 4];
    for (blk, block) in blocks.iter_mut().enumerate() {
        for (pos, slot) in block.iter_mut().enumerate() {
            let shift = pos * 4 + blk;
            *slot = (((q[0] >> shift) & 1)
                | (((q[1] >> shift) & 1) << 1)
                | (((q[2] >> shift) & 1) << 2)
                | (((q[3] >> shift) & 1) << 3)
                | (((q[4] >> shift) & 1) << 4)
                | (((q[5] >> shift) & 1) << 5)
                | (((q[6] >> shift) & 1) << 6)
                | (((q[7] >> shift) & 1) << 7)) as u8;
        }
    }

    blocks
}

/// Replicates a single 16-byte round key across all 4 block lanes in bitsliced form.
#[inline]
fn pack_round_key(rk: &[u8; 16]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for (pos, &b) in rk.iter().enumerate() {
        let shift = pos * 4;
        for (bit, plane) in q.iter_mut().enumerate() {
            let mask = 0u64.wrapping_sub(u64::from((b >> bit) & 1)) & 0xF;
            *plane |= mask << shift;
        }
    }

    q
}

#[inline]
fn add_round_key_bs(q: &mut [u64; 8], rk: &[u64; 8]) {
    for (dst, &k) in q.iter_mut().zip(rk.iter()) {
        *dst ^= k;
    }
}

#[inline]
fn shift_rows_bs(q: &mut [u64; 8]) {
    const ROW0: u64 = 0x000F_000F_000F_000F;
    const ROW1: u64 = 0x00F0_00F0_00F0_00F0;
    const ROW2: u64 = 0x0F00_0F00_0F00_0F00;
    const ROW3: u64 = 0xF000_F000_F000_F000;

    for plane in q.iter_mut() {
        let x = *plane;
        *plane = (x & ROW0)
            | (x & ROW1).rotate_right(16)
            | (x & ROW2).rotate_right(32)
            | (x & ROW3).rotate_right(48);
    }
}

#[inline]
const fn rot_row1(x: u64) -> u64 {
    ((x & 0x000F_000F_000F_000F) << 12) | ((x >> 4) & 0x0FFF_0FFF_0FFF_0FFF)
}

#[inline]
const fn rot_row2(x: u64) -> u64 {
    ((x & 0x00FF_00FF_00FF_00FF) << 8) | ((x >> 8) & 0x00FF_00FF_00FF_00FF)
}

#[inline]
const fn rot_row3(x: u64) -> u64 {
    ((x & 0x0FFF_0FFF_0FFF_0FFF) << 4) | ((x >> 12) & 0x000F_000F_000F_000F)
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn mix_columns_bs(q: &mut [u64; 8]) {
    let mut r1 = [0u64; 8];
    let mut r2 = [0u64; 8];
    let mut r3 = [0u64; 8];
    let mut d = [0u64; 8];

    for i in 0..8 {
        r1[i] = rot_row1(q[i]);
        r2[i] = rot_row2(q[i]);
        r3[i] = rot_row3(q[i]);
        d[i] = q[i] ^ r1[i];
    }

    // `2 * d` in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`.
    let d7 = d[7];
    let mul2 = [d7, d[0] ^ d7, d[1], d[2] ^ d7, d[3] ^ d7, d[4], d[5], d[6]];
    for i in 0..8 {
        q[i] = mul2[i] ^ r1[i] ^ r2[i] ^ r3[i];
    }
}

/// Expands a 128-bit AES key into 11 round keys (constant-time, zero lookup tables).
#[allow(clippy::indexing_slicing)]
fn expand_aes128_keys(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }

    for i in 4..44 {
        let mut temp = w[i - 1];
        if i % 4 == 0 {
            temp = [temp[1], temp[2], temp[3], temp[0]];
            temp = sub_word_ct(temp);
            temp[0] ^= RCON[i / 4 - 1];
        }

        let prev = w[i - 4];
        w[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }

    let mut rks = [[0u8; 16]; 11];
    for r in 0..11 {
        for c in 0..4 {
            rks[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }

    w.zeroize();
    rks
}

/// Expands a 256-bit AES key into 15 round keys (constant-time, zero lookup tables).
#[allow(clippy::indexing_slicing)]
fn expand_aes256_keys(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }

    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [temp[1], temp[2], temp[3], temp[0]];
            temp = sub_word_ct(temp);
            temp[0] ^= RCON[i / 8 - 1];
        } else if i % 8 == 4 {
            temp = sub_word_ct(temp);
        }

        let prev = w[i - 8];
        w[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }

    let mut rks = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rks[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }

    w.zeroize();
    rks
}

fn encrypt_4blocks_portable<const NR_PLUS_1: usize>(
    rks_bs: &[[u64; 8]; NR_PLUS_1],
    blocks: &[[u8; 16]; 4],
) -> [[u8; 16]; 4] {
    let mut q = pack_4blocks(blocks);
    if let Some(rk0) = rks_bs.first() {
        add_round_key_bs(&mut q, rk0);
    }

    let last_idx = NR_PLUS_1 - 1;
    for rk in rks_bs.iter().skip(1).take(last_idx - 1) {
        bitsliced_sbox(&mut q);
        shift_rows_bs(&mut q);
        mix_columns_bs(&mut q);
        add_round_key_bs(&mut q, rk);
    }

    bitsliced_sbox(&mut q);
    shift_rows_bs(&mut q);
    if let Some(rkl) = rks_bs.get(last_idx) {
        add_round_key_bs(&mut q, rkl);
    }

    let out = unpack_4blocks(&q);
    q.zeroize();
    out
}

/// Hardware `x86_64` AES-NI single-block encryption (`NR = 10` for AES-128, `14` for AES-256).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __carbyne_isa_aesni_encrypt_block<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    block: [u8; 16],
) -> [u8; 16] {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };

    // SAFETY: `block` is 16 bytes.
    let mut st = unsafe { _mm_loadu_si128(block.as_ptr().cast::<__m128i>()) };
    // SAFETY: `rks[0]` is 16 bytes.
    let k0 = unsafe { _mm_loadu_si128(rks.as_ptr().cast::<__m128i>()) };
    st = _mm_xor_si128(st, k0);

    for rk in rks.iter().skip(1).take(NR_PLUS_1 - 2) {
        // SAFETY: `rk` is 16 bytes.
        let k = unsafe { _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()) };
        st = _mm_aesenc_si128(st, k);
    }

    if let Some(last) = rks.last() {
        // SAFETY: `last` is 16 bytes.
        let kl = unsafe { _mm_loadu_si128(last.as_ptr().cast::<__m128i>()) };
        st = _mm_aesenclast_si128(st, kl);
    }

    let mut out = [0u8; 16];
    // SAFETY: `out` is 16 writable bytes.
    unsafe { _mm_storeu_si128(out.as_mut_ptr().cast::<__m128i>(), st) };
    out
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
const AVX512_VAES: CpuFeatures = CpuFeatures::X86_AVX512F
    .union(CpuFeatures::X86_AVX512VL)
    .union(CpuFeatures::X86_AVX512BW)
    .union(CpuFeatures::X86_VAES);

#[cfg(all(not(miri), target_arch = "x86_64"))]
const AVX512_VAES_VPCLMUL: CpuFeatures = AVX512_VAES.union(CpuFeatures::X86_VPCLMULQDQ);

/// Hardware `x86_64` AVX-512 + VAES 32-block (`512`-byte, `8 x __m512i`) pipelined CTR-32 kernel.
///
/// Keeps all `NR_PLUS_1` round keys (`11` or `15`) and all `8` ZMM data blocks (`zmm0..zmm7`)
/// permanently resident in the 32-entry AVX-512 register file with zero stack spills.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,vaes")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_ptr_alignment,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_avx512_vaes_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m128i, __m512i, _mm_loadu_si128, _mm512_add_epi32, _mm512_aesenc_epi128,
        _mm512_aesenclast_epi128, _mm512_broadcast_i32x4, _mm512_loadu_si512, _mm512_set_epi32,
        _mm512_shuffle_epi8, _mm512_storeu_si512, _mm512_xor_si512,
    };

    #[target_feature(enable = "avx512f")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn bcast_rk<const N: usize>(rks: &[[u8; 16]; N], idx: usize) -> __m512i {
        // SAFETY: caller passes `idx % N < N`.
        let k128 = unsafe { _mm_loadu_si128(rks[idx % N].as_ptr().cast::<__m128i>()) };
        _mm512_broadcast_i32x4(k128)
    }

    #[target_feature(enable = "avx512f")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn xor_mem512(base: *mut u8, off: usize, ks: __m512i) {
        // SAFETY: caller guarantees `off + 64` is within `base`'s writable chunk.
        let ptr = unsafe { base.add(off) }.cast::<__m512i>();
        // SAFETY: `ptr` points to 64 readable bytes.
        let pt = unsafe { _mm512_loadu_si512(ptr) };
        let ct = _mm512_xor_si512(pt, ks);
        // SAFETY: `ptr` points to 64 writable bytes.
        unsafe { _mm512_storeu_si512(ptr, ct) };
    }

    const {
        assert!(NR_PLUS_1 == 11 || NR_PLUS_1 == 15);
    }

    let rk0 = bcast_rk(rks, 0);
    let rk1 = bcast_rk(rks, 1);
    let rk2 = bcast_rk(rks, 2);
    let rk3 = bcast_rk(rks, 3);
    let rk4 = bcast_rk(rks, 4);
    let rk5 = bcast_rk(rks, 5);
    let rk6 = bcast_rk(rks, 6);
    let rk7 = bcast_rk(rks, 7);
    let rk8 = bcast_rk(rks, 8);
    let rk9 = bcast_rk(rks, 9);
    let rk10 = bcast_rk(rks, 10);
    let rk11 = bcast_rk(rks, 11);
    let rk12 = bcast_rk(rks, 12);
    let rk13 = bcast_rk(rks, 13);
    let rk14 = bcast_rk(rks, 14);

    let mut base_le_ctr = [0u8; 16];
    base_le_ctr[..12].copy_from_slice(&iv_prefix);
    // SAFETY: `base_le_ctr` is 16 bytes.
    let prefix512 =
        _mm512_broadcast_i32x4(unsafe { _mm_loadu_si128(base_le_ctr.as_ptr().cast::<__m128i>()) });
    base_le_ctr.zeroize();

    let bswap_ctr = _mm512_set_epi32(
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
    );

    let inc8 = _mm512_set_epi32(8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0);

    let c_init = *counter;
    let mut ctr_le0 = _mm512_add_epi32(
        prefix512,
        _mm512_set_epi32(
            c_init.wrapping_add(3) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(2) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(1) as i32,
            0,
            0,
            0,
            c_init as i32,
            0,
            0,
            0,
        ),
    );

    let mut ctr_le1 = _mm512_add_epi32(
        prefix512,
        _mm512_set_epi32(
            c_init.wrapping_add(7) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(6) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(5) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(4) as i32,
            0,
            0,
            0,
        ),
    );

    macro_rules! round8 {
        ($k:ident, $b0:ident, $b1:ident, $b2:ident, $b3:ident, $b4:ident, $b5:ident, $b6:ident, $b7:ident) => {
            $b0 = _mm512_aesenc_epi128($b0, $k);
            $b1 = _mm512_aesenc_epi128($b1, $k);
            $b2 = _mm512_aesenc_epi128($b2, $k);
            $b3 = _mm512_aesenc_epi128($b3, $k);
            $b4 = _mm512_aesenc_epi128($b4, $k);
            $b5 = _mm512_aesenc_epi128($b5, $k);
            $b6 = _mm512_aesenc_epi128($b6, $k);
            $b7 = _mm512_aesenc_epi128($b7, $k);
        };
    }

    let (chunks32, rem32) = buf.as_chunks_mut::<512>();
    for chunk32 in chunks32 {
        *counter = counter.wrapping_add(32);

        let l0 = ctr_le0;
        let l1 = ctr_le1;
        let l2 = _mm512_add_epi32(l0, inc8);
        let l3 = _mm512_add_epi32(l1, inc8);
        let l4 = _mm512_add_epi32(l2, inc8);
        let l5 = _mm512_add_epi32(l3, inc8);
        let l6 = _mm512_add_epi32(l4, inc8);
        let l7 = _mm512_add_epi32(l5, inc8);
        ctr_le0 = _mm512_add_epi32(l6, inc8);
        ctr_le1 = _mm512_add_epi32(l7, inc8);

        let mut b0 = _mm512_xor_si512(_mm512_shuffle_epi8(l0, bswap_ctr), rk0);
        let mut b1 = _mm512_xor_si512(_mm512_shuffle_epi8(l1, bswap_ctr), rk0);
        let mut b2 = _mm512_xor_si512(_mm512_shuffle_epi8(l2, bswap_ctr), rk0);
        let mut b3 = _mm512_xor_si512(_mm512_shuffle_epi8(l3, bswap_ctr), rk0);
        let mut b4 = _mm512_xor_si512(_mm512_shuffle_epi8(l4, bswap_ctr), rk0);
        let mut b5 = _mm512_xor_si512(_mm512_shuffle_epi8(l5, bswap_ctr), rk0);
        let mut b6 = _mm512_xor_si512(_mm512_shuffle_epi8(l6, bswap_ctr), rk0);
        let mut b7 = _mm512_xor_si512(_mm512_shuffle_epi8(l7, bswap_ctr), rk0);

        round8!(rk1, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk2, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk3, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk4, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk5, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk6, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk7, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk8, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk9, b0, b1, b2, b3, b4, b5, b6, b7);

        let kl = if NR_PLUS_1 == 15 {
            round8!(rk10, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(rk11, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(rk12, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(rk13, b0, b1, b2, b3, b4, b5, b6, b7);
            rk14
        } else {
            rk10
        };

        b0 = _mm512_aesenclast_epi128(b0, kl);
        b1 = _mm512_aesenclast_epi128(b1, kl);
        b2 = _mm512_aesenclast_epi128(b2, kl);
        b3 = _mm512_aesenclast_epi128(b3, kl);
        b4 = _mm512_aesenclast_epi128(b4, kl);
        b5 = _mm512_aesenclast_epi128(b5, kl);
        b6 = _mm512_aesenclast_epi128(b6, kl);
        b7 = _mm512_aesenclast_epi128(b7, kl);

        let base = chunk32.as_mut_ptr();
        for (i, ks) in [b0, b1, b2, b3, b4, b5, b6, b7].into_iter().enumerate() {
            xor_mem512(base, i * 64, ks);
        }
    }

    let (chunks16, rem) = rem32.as_chunks_mut::<256>();
    for chunk16 in chunks16 {
        *counter = counter.wrapping_add(16);

        let l0 = ctr_le0;
        let l1 = ctr_le1;
        let l2 = _mm512_add_epi32(l0, inc8);
        let l3 = _mm512_add_epi32(l1, inc8);
        ctr_le0 = _mm512_add_epi32(l2, inc8);
        ctr_le1 = _mm512_add_epi32(l3, inc8);

        let mut b0 = _mm512_xor_si512(_mm512_shuffle_epi8(l0, bswap_ctr), rk0);
        let mut b1 = _mm512_xor_si512(_mm512_shuffle_epi8(l1, bswap_ctr), rk0);
        let mut b2 = _mm512_xor_si512(_mm512_shuffle_epi8(l2, bswap_ctr), rk0);
        let mut b3 = _mm512_xor_si512(_mm512_shuffle_epi8(l3, bswap_ctr), rk0);

        macro_rules! round4 {
            ($k:ident) => {
                b0 = _mm512_aesenc_epi128(b0, $k);
                b1 = _mm512_aesenc_epi128(b1, $k);
                b2 = _mm512_aesenc_epi128(b2, $k);
                b3 = _mm512_aesenc_epi128(b3, $k);
            };
        }

        round4!(rk1);
        round4!(rk2);
        round4!(rk3);
        round4!(rk4);
        round4!(rk5);
        round4!(rk6);
        round4!(rk7);
        round4!(rk8);
        round4!(rk9);

        let kl = if NR_PLUS_1 == 15 {
            round4!(rk10);
            round4!(rk11);
            round4!(rk12);
            round4!(rk13);
            rk14
        } else {
            rk10
        };

        b0 = _mm512_aesenclast_epi128(b0, kl);
        b1 = _mm512_aesenclast_epi128(b1, kl);
        b2 = _mm512_aesenclast_epi128(b2, kl);
        b3 = _mm512_aesenclast_epi128(b3, kl);

        let base = chunk16.as_mut_ptr();
        for (i, ks) in [b0, b1, b2, b3].into_iter().enumerate() {
            xor_mem512(base, i * 64, ks);
        }
    }

    if !rem.is_empty() {
        // SAFETY: VAES implies AES-NI.
        unsafe {
            __carbyne_isa_aesni_ctr32_xor(rks, iv_prefix, counter, rem);
        }
    }
}

/// Hardware `x86_64` AVX-512 + VAES + VPCLMULQDQ single-pass stitched `AES-GCM` encrypt/decrypt kernel.
///
/// Processes `512` bytes (`8 x __m512i`) per iteration with all `NR_PLUS_1` round keys in `zmm`
/// registers, stores output once, and feeds ciphertext ZMM vectors directly into 16-way
/// `VPCLMULQDQ` GHASH without a second memory pass.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,vaes,vpclmulqdq")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_ptr_alignment,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]
unsafe fn __carbyne_isa_avx512_vaes_vpclmul_gcm_crypt<
    const NR_PLUS_1: usize,
    const DECRYPT: bool,
>(
    rks: &[[u8; 16]; NR_PLUS_1],
    hp_ref: &[[u64; 2]; 8],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    acc: &mut (u64, u64),
    buf: &mut [u8],
) -> usize {
    use core::arch::x86_64::{
        __m128i, __m512i, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set_epi64x, _mm_shuffle_epi32,
        _mm_slli_si128, _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_castsi256_si128,
        _mm256_extracti128_si256, _mm256_xor_si256, _mm512_add_epi32, _mm512_aesenc_epi128,
        _mm512_aesenclast_epi128, _mm512_and_si512, _mm512_broadcast_i32x4, _mm512_bslli_epi128,
        _mm512_bsrli_epi128, _mm512_castsi512_si256, _mm512_clmulepi64_epi128,
        _mm512_extracti64x4_epi64, _mm512_loadu_si512, _mm512_set_epi32, _mm512_set_epi64,
        _mm512_shuffle_epi8, _mm512_shuffle_epi32, _mm512_storeu_si512, _mm512_xor_si512,
        _mm512_zextsi128_si512,
    };

    #[repr(C, align(64))]
    struct Ghash512Pows {
        p: [__m512i; 4],
        m: [__m512i; 4],
    }

    #[target_feature(enable = "avx512f")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn bcast_rk<const N: usize>(rks: &[[u8; 16]; N], idx: usize) -> __m512i {
        // SAFETY: `idx % N < N`.
        let k128 = unsafe { _mm_loadu_si128(rks[idx % N].as_ptr().cast::<__m128i>()) };
        _mm512_broadcast_i32x4(k128)
    }

    #[target_feature(enable = "avx512f,vaes")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn finish_store512<const DEC: bool>(
        base: *mut u8,
        off: usize,
        bi: __m512i,
        kl: __m512i,
    ) -> __m512i {
        // SAFETY: caller guarantees `off + 64` is within `base`'s writable chunk.
        let ptr = unsafe { base.add(off) }.cast::<__m512i>();
        // SAFETY: `ptr` points to 64 readable bytes.
        let inp = unsafe { _mm512_loadu_si512(ptr) };
        let ks = _mm512_aesenclast_epi128(bi, kl);
        let out = _mm512_xor_si512(inp, ks);
        // SAFETY: `ptr` points to 64 writable bytes.
        unsafe { _mm512_storeu_si512(ptr, out) };
        if DEC { inp } else { out }
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn pack_h4(hp: &[[u64; 2]; 8], base_high: usize) -> __m512i {
        _mm512_set_epi64(
            hp[base_high - 4][1] as i64,
            hp[base_high - 4][0] as i64,
            hp[base_high - 3][1] as i64,
            hp[base_high - 3][0] as i64,
            hp[base_high - 2][1] as i64,
            hp[base_high - 2][0] as i64,
            hp[base_high - 1][1] as i64,
            hp[base_high - 1][0] as i64,
        )
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn derive_m512(p: __m512i, low64_mask: __m512i) -> __m512i {
        _mm512_and_si512(_mm512_xor_si512(p, _mm512_bsrli_epi128::<8>(p)), low64_mask)
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn mul_h8_512(p: __m512i, h8_512: __m512i, m8_512: __m512i, poly512: __m512i) -> __m512i {
        let lo = _mm512_clmulepi64_epi128::<0x00>(p, h8_512);
        let hi = _mm512_clmulepi64_epi128::<0x11>(p, h8_512);
        let px = _mm512_xor_si512(p, _mm512_bsrli_epi128::<8>(p));
        let mid_raw = _mm512_clmulepi64_epi128::<0x00>(px, m8_512);
        let mid = _mm512_xor_si512(mid_raw, _mm512_xor_si512(lo, hi));
        let lo_f = _mm512_xor_si512(lo, _mm512_bslli_epi128::<8>(mid));
        let hi_f = _mm512_xor_si512(hi, _mm512_bsrli_epi128::<8>(mid));
        let t1 = _mm512_clmulepi64_epi128::<0x10>(lo_f, poly512);
        let s1 = _mm512_xor_si512(_mm512_shuffle_epi32::<0x4E>(lo_f), t1);
        let t2 = _mm512_clmulepi64_epi128::<0x10>(s1, poly512);
        _mm512_xor_si512(hi_f, _mm512_xor_si512(_mm512_shuffle_epi32::<0x4E>(s1), t2))
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn ghash_step_16(
        y: __m128i,
        ct0: __m512i,
        ct1: __m512i,
        ct2: __m512i,
        ct3: __m512i,
        pows: &Ghash512Pows,
        bswap_ghash: __m512i,
        poly128: __m128i,
    ) -> __m128i {
        let x1 = _mm512_shuffle_epi8(ct1, bswap_ghash);
        let x2 = _mm512_shuffle_epi8(ct2, bswap_ghash);
        let x3 = _mm512_shuffle_epi8(ct3, bswap_ghash);

        let x0 = _mm512_xor_si512(
            _mm512_shuffle_epi8(ct0, bswap_ghash),
            _mm512_zextsi128_si512(y),
        );

        let mut lo512 = _mm512_clmulepi64_epi128::<0x00>(x1, pows.p[1]);
        let mut hi512 = _mm512_clmulepi64_epi128::<0x11>(x1, pows.p[1]);
        let mut mid512 = _mm512_clmulepi64_epi128::<0x00>(
            _mm512_xor_si512(x1, _mm512_bsrli_epi128::<8>(x1)),
            pows.m[1],
        );

        lo512 = _mm512_xor_si512(lo512, _mm512_clmulepi64_epi128::<0x00>(x2, pows.p[2]));
        hi512 = _mm512_xor_si512(hi512, _mm512_clmulepi64_epi128::<0x11>(x2, pows.p[2]));
        mid512 = _mm512_xor_si512(
            mid512,
            _mm512_clmulepi64_epi128::<0x00>(
                _mm512_xor_si512(x2, _mm512_bsrli_epi128::<8>(x2)),
                pows.m[2],
            ),
        );

        lo512 = _mm512_xor_si512(lo512, _mm512_clmulepi64_epi128::<0x00>(x3, pows.p[3]));
        hi512 = _mm512_xor_si512(hi512, _mm512_clmulepi64_epi128::<0x11>(x3, pows.p[3]));
        mid512 = _mm512_xor_si512(
            mid512,
            _mm512_clmulepi64_epi128::<0x00>(
                _mm512_xor_si512(x3, _mm512_bsrli_epi128::<8>(x3)),
                pows.m[3],
            ),
        );

        lo512 = _mm512_xor_si512(lo512, _mm512_clmulepi64_epi128::<0x00>(x0, pows.p[0]));
        hi512 = _mm512_xor_si512(hi512, _mm512_clmulepi64_epi128::<0x11>(x0, pows.p[0]));
        mid512 = _mm512_xor_si512(
            mid512,
            _mm512_clmulepi64_epi128::<0x00>(
                _mm512_xor_si512(x0, _mm512_bsrli_epi128::<8>(x0)),
                pows.m[0],
            ),
        );

        let lo256 = _mm256_xor_si256(
            _mm512_castsi512_si256(lo512),
            _mm512_extracti64x4_epi64::<1>(lo512),
        );

        let lo = _mm_xor_si128(
            _mm256_castsi256_si128(lo256),
            _mm256_extracti128_si256::<1>(lo256),
        );

        let hi256 = _mm256_xor_si256(
            _mm512_castsi512_si256(hi512),
            _mm512_extracti64x4_epi64::<1>(hi512),
        );

        let hi = _mm_xor_si128(
            _mm256_castsi256_si128(hi256),
            _mm256_extracti128_si256::<1>(hi256),
        );

        let mid256 = _mm256_xor_si256(
            _mm512_castsi512_si256(mid512),
            _mm512_extracti64x4_epi64::<1>(mid512),
        );

        let mid_raw = _mm_xor_si128(
            _mm256_castsi256_si128(mid256),
            _mm256_extracti128_si256::<1>(mid256),
        );

        let mid = _mm_xor_si128(mid_raw, _mm_xor_si128(lo, hi));
        let lo_f = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
        let hi_f = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
        let t1 = _mm_clmulepi64_si128::<0x10>(lo_f, poly128);
        let s1 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo_f), t1);
        let t2 = _mm_clmulepi64_si128::<0x10>(s1, poly128);
        _mm_xor_si128(hi_f, _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(s1), t2))
    }

    const {
        assert!(NR_PLUS_1 == 11 || NR_PLUS_1 == 15);
    }

    let rk0 = bcast_rk(rks, 0);
    let rk1 = bcast_rk(rks, 1);
    let rk2 = bcast_rk(rks, 2);
    let rk3 = bcast_rk(rks, 3);
    let rk4 = bcast_rk(rks, 4);
    let rk5 = bcast_rk(rks, 5);
    let rk6 = bcast_rk(rks, 6);
    let rk7 = bcast_rk(rks, 7);
    let rk8 = bcast_rk(rks, 8);
    let rk9 = bcast_rk(rks, 9);
    let rk10 = bcast_rk(rks, 10);
    let rk11 = bcast_rk(rks, 11);
    let rk12 = bcast_rk(rks, 12);
    let rk13 = bcast_rk(rks, 13);
    let rk14 = bcast_rk(rks, 14);

    let poly512 = _mm512_set_epi64(
        0xC200_0000_0000_0000_u64 as i64,
        0,
        0xC200_0000_0000_0000_u64 as i64,
        0,
        0xC200_0000_0000_0000_u64 as i64,
        0,
        0xC200_0000_0000_0000_u64 as i64,
        0,
    );

    let low64_mask = _mm512_set_epi64(0, -1, 0, -1, 0, -1, 0, -1);
    let h8_lo = hp_ref[7][0] as i64;
    let h8_hi = hp_ref[7][1] as i64;
    let h8_x = (hp_ref[7][0] ^ hp_ref[7][1]) as i64;
    let h8_512 = _mm512_set_epi64(h8_hi, h8_lo, h8_hi, h8_lo, h8_hi, h8_lo, h8_hi, h8_lo);
    let m8_512 = _mm512_set_epi64(0, h8_x, 0, h8_x, 0, h8_x, 0, h8_x);
    let p_8_5 = pack_h4(hp_ref, 8);
    let p_4_1 = pack_h4(hp_ref, 4);
    let p_16_13 = mul_h8_512(p_8_5, h8_512, m8_512, poly512);
    let p_12_9 = mul_h8_512(p_4_1, h8_512, m8_512, poly512);

    let mut pows = Ghash512Pows {
        p: [p_16_13, p_12_9, p_8_5, p_4_1],
        m: [
            derive_m512(p_16_13, low64_mask),
            derive_m512(p_12_9, low64_mask),
            derive_m512(p_8_5, low64_mask),
            derive_m512(p_4_1, low64_mask),
        ],
    };

    let mut base_le_ctr = [0u8; 16];
    base_le_ctr[..12].copy_from_slice(&iv_prefix);
    // SAFETY: `base_le_ctr` is 16 bytes.
    let prefix512 =
        _mm512_broadcast_i32x4(unsafe { _mm_loadu_si128(base_le_ctr.as_ptr().cast::<__m128i>()) });
    base_le_ctr.zeroize();

    let bswap_ctr = _mm512_set_epi32(
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
    );

    let bswap_ghash = _mm512_set_epi64(
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
    );

    let poly128 = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 0);
    let inc8 = _mm512_set_epi32(8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0);

    let c_init = *counter;
    let mut ctr_le0 = _mm512_add_epi32(
        prefix512,
        _mm512_set_epi32(
            c_init.wrapping_add(3) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(2) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(1) as i32,
            0,
            0,
            0,
            c_init as i32,
            0,
            0,
            0,
        ),
    );

    let mut ctr_le1 = _mm512_add_epi32(
        prefix512,
        _mm512_set_epi32(
            c_init.wrapping_add(7) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(6) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(5) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(4) as i32,
            0,
            0,
            0,
        ),
    );

    let mut y = _mm_set_epi64x(acc.0 as i64, acc.1 as i64);

    macro_rules! round8 {
        ($k:ident, $b0:ident, $b1:ident, $b2:ident, $b3:ident, $b4:ident, $b5:ident, $b6:ident, $b7:ident) => {
            $b0 = _mm512_aesenc_epi128($b0, $k);
            $b1 = _mm512_aesenc_epi128($b1, $k);
            $b2 = _mm512_aesenc_epi128($b2, $k);
            $b3 = _mm512_aesenc_epi128($b3, $k);
            $b4 = _mm512_aesenc_epi128($b4, $k);
            $b5 = _mm512_aesenc_epi128($b5, $k);
            $b6 = _mm512_aesenc_epi128($b6, $k);
            $b7 = _mm512_aesenc_epi128($b7, $k);
        };
    }

    let mut processed = 0usize;
    let (chunks32, rem32) = buf.as_chunks_mut::<512>();
    for chunk32 in chunks32 {
        *counter = counter.wrapping_add(32);
        processed += 512;

        let l0 = ctr_le0;
        let l1 = ctr_le1;
        let l2 = _mm512_add_epi32(l0, inc8);
        let l3 = _mm512_add_epi32(l1, inc8);
        let l4 = _mm512_add_epi32(l2, inc8);
        let l5 = _mm512_add_epi32(l3, inc8);
        let l6 = _mm512_add_epi32(l4, inc8);
        let l7 = _mm512_add_epi32(l5, inc8);
        ctr_le0 = _mm512_add_epi32(l6, inc8);
        ctr_le1 = _mm512_add_epi32(l7, inc8);

        let mut b0 = _mm512_xor_si512(_mm512_shuffle_epi8(l0, bswap_ctr), rk0);
        let mut b1 = _mm512_xor_si512(_mm512_shuffle_epi8(l1, bswap_ctr), rk0);
        let mut b2 = _mm512_xor_si512(_mm512_shuffle_epi8(l2, bswap_ctr), rk0);
        let mut b3 = _mm512_xor_si512(_mm512_shuffle_epi8(l3, bswap_ctr), rk0);
        let mut b4 = _mm512_xor_si512(_mm512_shuffle_epi8(l4, bswap_ctr), rk0);
        let mut b5 = _mm512_xor_si512(_mm512_shuffle_epi8(l5, bswap_ctr), rk0);
        let mut b6 = _mm512_xor_si512(_mm512_shuffle_epi8(l6, bswap_ctr), rk0);
        let mut b7 = _mm512_xor_si512(_mm512_shuffle_epi8(l7, bswap_ctr), rk0);

        round8!(rk1, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk2, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk3, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk4, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk5, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk6, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk7, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk8, b0, b1, b2, b3, b4, b5, b6, b7);
        round8!(rk9, b0, b1, b2, b3, b4, b5, b6, b7);

        let kl = if NR_PLUS_1 == 15 {
            round8!(rk10, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(rk11, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(rk12, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(rk13, b0, b1, b2, b3, b4, b5, b6, b7);
            rk14
        } else {
            rk10
        };

        let base = chunk32.as_mut_ptr();
        let ct0 = finish_store512::<DECRYPT>(base, 0, b0, kl);
        let ct1 = finish_store512::<DECRYPT>(base, 64, b1, kl);
        let ct2 = finish_store512::<DECRYPT>(base, 128, b2, kl);
        let ct3 = finish_store512::<DECRYPT>(base, 192, b3, kl);
        y = ghash_step_16(y, ct0, ct1, ct2, ct3, &pows, bswap_ghash, poly128);

        let ct4 = finish_store512::<DECRYPT>(base, 256, b4, kl);
        let ct5 = finish_store512::<DECRYPT>(base, 320, b5, kl);
        let ct6 = finish_store512::<DECRYPT>(base, 384, b6, kl);
        let ct7 = finish_store512::<DECRYPT>(base, 448, b7, kl);
        y = ghash_step_16(y, ct4, ct5, ct6, ct7, &pows, bswap_ghash, poly128);
    }

    let (chunks16, _) = rem32.as_chunks_mut::<256>();
    for chunk16 in chunks16 {
        *counter = counter.wrapping_add(16);
        processed += 256;

        let l0 = ctr_le0;
        let l1 = ctr_le1;
        let l2 = _mm512_add_epi32(l0, inc8);
        let l3 = _mm512_add_epi32(l1, inc8);
        ctr_le0 = _mm512_add_epi32(l2, inc8);
        ctr_le1 = _mm512_add_epi32(l3, inc8);

        let mut b0 = _mm512_xor_si512(_mm512_shuffle_epi8(l0, bswap_ctr), rk0);
        let mut b1 = _mm512_xor_si512(_mm512_shuffle_epi8(l1, bswap_ctr), rk0);
        let mut b2 = _mm512_xor_si512(_mm512_shuffle_epi8(l2, bswap_ctr), rk0);
        let mut b3 = _mm512_xor_si512(_mm512_shuffle_epi8(l3, bswap_ctr), rk0);

        macro_rules! round4 {
            ($k:ident) => {
                b0 = _mm512_aesenc_epi128(b0, $k);
                b1 = _mm512_aesenc_epi128(b1, $k);
                b2 = _mm512_aesenc_epi128(b2, $k);
                b3 = _mm512_aesenc_epi128(b3, $k);
            };
        }

        round4!(rk1);
        round4!(rk2);
        round4!(rk3);
        round4!(rk4);
        round4!(rk5);
        round4!(rk6);
        round4!(rk7);
        round4!(rk8);
        round4!(rk9);

        let kl = if NR_PLUS_1 == 15 {
            round4!(rk10);
            round4!(rk11);
            round4!(rk12);
            round4!(rk13);
            rk14
        } else {
            rk10
        };

        let base = chunk16.as_mut_ptr();
        let ct0 = finish_store512::<DECRYPT>(base, 0, b0, kl);
        let ct1 = finish_store512::<DECRYPT>(base, 64, b1, kl);
        let ct2 = finish_store512::<DECRYPT>(base, 128, b2, kl);
        let ct3 = finish_store512::<DECRYPT>(base, 192, b3, kl);

        y = ghash_step_16(y, ct0, ct1, ct2, ct3, &pows, bswap_ghash, poly128);
    }

    let mut pair_out = [0u64; 2];
    // SAFETY: `pair_out` is 16 writable bytes.
    unsafe { _mm_storeu_si128(pair_out.as_mut_ptr().cast::<__m128i>(), y) };
    *acc = (pair_out[1], pair_out[0]);
    pair_out.zeroize();

    let zero512 = _mm512_xor_si512(poly512, poly512);
    for slot in &mut pows.p {
        // SAFETY: `slot` is an aligned writable `__m512i` on the stack.
        unsafe { core::ptr::write_volatile(slot, zero512) };
    }

    for slot in &mut pows.m {
        // SAFETY: `slot` is an aligned writable `__m512i` on the stack.
        unsafe { core::ptr::write_volatile(slot, zero512) };
    }

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    processed
}

/// Hardware `x86_64` VAES + AVX2 16-block (`256`-byte) pipelined CTR-32 encryption kernel.
///
/// Broadcasts one round key per round (`vbroadcasti128`) so all 8 YMM data registers (`ymm0..ymm7`)
/// remain 100% resident in the 16-register VEX YMM file with zero stack spills.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "vaes,avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_ptr_alignment,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_vaes_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm256_add_epi32, _mm256_aesenc_epi128,
        _mm256_aesenclast_epi128, _mm256_broadcastsi128_si256, _mm256_loadu_si256,
        _mm256_set_epi32, _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_xor_si256,
    };

    const {
        assert!(NR_PLUS_1 >= 2);
    }

    let mut base_le_ctr = [0u8; 16];
    base_le_ctr[..12].copy_from_slice(&iv_prefix);
    // SAFETY: `base_le_ctr` is 16 bytes.
    let prefix256 = _mm256_broadcastsi128_si256(unsafe {
        _mm_loadu_si128(base_le_ctr.as_ptr().cast::<__m128i>())
    });

    base_le_ctr.zeroize();

    let bswap_ctr = _mm256_set_epi32(
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
        0x0c0d_0e0f,
        0x0b0a_0908,
        0x0706_0504,
        0x0302_0100,
    );

    let inc4 = _mm256_set_epi32(4, 0, 0, 0, 4, 0, 0, 0);

    let c_init = *counter;
    let mut ctr_le0 = _mm256_add_epi32(
        prefix256,
        _mm256_set_epi32(
            c_init.wrapping_add(1) as i32,
            0,
            0,
            0,
            c_init as i32,
            0,
            0,
            0,
        ),
    );

    let mut ctr_le1 = _mm256_add_epi32(
        prefix256,
        _mm256_set_epi32(
            c_init.wrapping_add(3) as i32,
            0,
            0,
            0,
            c_init.wrapping_add(2) as i32,
            0,
            0,
            0,
        ),
    );

    let (chunks16, rem) = buf.as_chunks_mut::<256>();
    for chunk16 in chunks16 {
        *counter = counter.wrapping_add(16);

        let l0 = ctr_le0;
        let l1 = ctr_le1;
        let l2 = _mm256_add_epi32(l0, inc4);
        let l3 = _mm256_add_epi32(l1, inc4);
        let l4 = _mm256_add_epi32(l2, inc4);
        let l5 = _mm256_add_epi32(l3, inc4);
        let l6 = _mm256_add_epi32(l4, inc4);
        let l7 = _mm256_add_epi32(l5, inc4);
        ctr_le0 = _mm256_add_epi32(l6, inc4);
        ctr_le1 = _mm256_add_epi32(l7, inc4);

        // SAFETY: `rks[0]` is 16 bytes.
        let k0 = _mm256_broadcastsi128_si256(unsafe {
            _mm_loadu_si128(rks[0].as_ptr().cast::<__m128i>())
        });

        let mut b0 = _mm256_xor_si256(_mm256_shuffle_epi8(l0, bswap_ctr), k0);
        let mut b1 = _mm256_xor_si256(_mm256_shuffle_epi8(l1, bswap_ctr), k0);
        let mut b2 = _mm256_xor_si256(_mm256_shuffle_epi8(l2, bswap_ctr), k0);
        let mut b3 = _mm256_xor_si256(_mm256_shuffle_epi8(l3, bswap_ctr), k0);
        let mut b4 = _mm256_xor_si256(_mm256_shuffle_epi8(l4, bswap_ctr), k0);
        let mut b5 = _mm256_xor_si256(_mm256_shuffle_epi8(l5, bswap_ctr), k0);
        let mut b6 = _mm256_xor_si256(_mm256_shuffle_epi8(l6, bswap_ctr), k0);
        let mut b7 = _mm256_xor_si256(_mm256_shuffle_epi8(l7, bswap_ctr), k0);

        for rk in &rks[1..(NR_PLUS_1 - 1)] {
            // SAFETY: `rk` is 16 bytes.
            let k = _mm256_broadcastsi128_si256(unsafe {
                _mm_loadu_si128(rk.as_ptr().cast::<__m128i>())
            });

            b0 = _mm256_aesenc_epi128(b0, k);
            b1 = _mm256_aesenc_epi128(b1, k);
            b2 = _mm256_aesenc_epi128(b2, k);
            b3 = _mm256_aesenc_epi128(b3, k);
            b4 = _mm256_aesenc_epi128(b4, k);
            b5 = _mm256_aesenc_epi128(b5, k);
            b6 = _mm256_aesenc_epi128(b6, k);
            b7 = _mm256_aesenc_epi128(b7, k);
        }

        // SAFETY: `rks[NR_PLUS_1 - 1]` is 16 bytes.
        let kl = _mm256_broadcastsi128_si256(unsafe {
            _mm_loadu_si128(rks[NR_PLUS_1 - 1].as_ptr().cast::<__m128i>())
        });

        b0 = _mm256_aesenclast_epi128(b0, kl);
        b1 = _mm256_aesenclast_epi128(b1, kl);
        b2 = _mm256_aesenclast_epi128(b2, kl);
        b3 = _mm256_aesenclast_epi128(b3, kl);
        b4 = _mm256_aesenclast_epi128(b4, kl);
        b5 = _mm256_aesenclast_epi128(b5, kl);
        b6 = _mm256_aesenclast_epi128(b6, kl);
        b7 = _mm256_aesenclast_epi128(b7, kl);

        let base = chunk16.as_mut_ptr();
        for (i, ks) in [b0, b1, b2, b3, b4, b5, b6, b7].into_iter().enumerate() {
            // SAFETY: `i * 32 + 32 <= 256`.
            let ptr = unsafe { base.add(i * 32) }.cast::<__m256i>();
            // SAFETY: `ptr` points to 32 bytes inside `chunk16`.
            let pt = unsafe { _mm256_loadu_si256(ptr) };
            let ct = _mm256_xor_si256(pt, ks);
            // SAFETY: `ptr` points to 32 writable bytes inside `chunk16`.
            unsafe { _mm256_storeu_si256(ptr, ct) };
        }
    }

    if !rem.is_empty() {
        // SAFETY: VAES implies AES-NI.
        unsafe {
            __carbyne_isa_aesni_ctr32_xor(rks, iv_prefix, counter, rem);
        }
    }
}

/// Hardware `x86_64` AES-NI 8-way pipelined CTR-32 encryption kernel (`inc32` big-endian counter).
///
/// Increments and byte-swaps the 32-bit counter entirely in XMM registers (zero stack store-to-load
/// forwarding stalls) and loads one round key per round so all 8 state registers remain unspilled.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_ptr_alignment,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_aesni_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128,
        _mm_or_si128, _mm_set_epi32, _mm_shufflehi_epi16, _mm_slli_epi16, _mm_srli_epi16,
        _mm_storeu_si128, _mm_xor_si128,
    };

    #[target_feature(enable = "aes")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn bswap_ctr_sse2(v: __m128i) -> __m128i {
        let swapped16 = _mm_or_si128(_mm_slli_epi16::<8>(v), _mm_srli_epi16::<8>(v));
        _mm_shufflehi_epi16::<0xB4>(swapped16)
    }

    const {
        assert!(NR_PLUS_1 >= 2);
    }

    let preswapped = [
        iv_prefix[1],
        iv_prefix[0],
        iv_prefix[3],
        iv_prefix[2],
        iv_prefix[5],
        iv_prefix[4],
        iv_prefix[7],
        iv_prefix[6],
        iv_prefix[9],
        iv_prefix[8],
        iv_prefix[11],
        iv_prefix[10],
        0,
        0,
        0,
        0,
    ];

    // SAFETY: `preswapped` is 16 bytes.
    let prefix128 = unsafe { _mm_loadu_si128(preswapped.as_ptr().cast::<__m128i>()) };
    let inc1 = _mm_set_epi32(1, 0, 0, 0);
    let mut ctr_le = _mm_add_epi32(prefix128, _mm_set_epi32(*counter as i32, 0, 0, 0));

    // 8-way interleaved AES-NI hides the 4-cycle `aesenc` latency completely.
    let (chunks8, rem) = buf.as_chunks_mut::<128>();
    for chunk8 in chunks8 {
        *counter = counter.wrapping_add(8);

        let l0 = ctr_le;
        let l1 = _mm_add_epi32(l0, inc1);
        let l2 = _mm_add_epi32(l1, inc1);
        let l3 = _mm_add_epi32(l2, inc1);
        let l4 = _mm_add_epi32(l3, inc1);
        let l5 = _mm_add_epi32(l4, inc1);
        let l6 = _mm_add_epi32(l5, inc1);
        let l7 = _mm_add_epi32(l6, inc1);
        ctr_le = _mm_add_epi32(l7, inc1);

        // SAFETY: `rks[0]` is 16 bytes.
        let k0 = unsafe { _mm_loadu_si128(rks[0].as_ptr().cast::<__m128i>()) };
        let mut b0 = _mm_xor_si128(bswap_ctr_sse2(l0), k0);
        let mut b1 = _mm_xor_si128(bswap_ctr_sse2(l1), k0);
        let mut b2 = _mm_xor_si128(bswap_ctr_sse2(l2), k0);
        let mut b3 = _mm_xor_si128(bswap_ctr_sse2(l3), k0);
        let mut b4 = _mm_xor_si128(bswap_ctr_sse2(l4), k0);
        let mut b5 = _mm_xor_si128(bswap_ctr_sse2(l5), k0);
        let mut b6 = _mm_xor_si128(bswap_ctr_sse2(l6), k0);
        let mut b7 = _mm_xor_si128(bswap_ctr_sse2(l7), k0);

        for rk in &rks[1..(NR_PLUS_1 - 1)] {
            // SAFETY: `rk` is 16 bytes.
            let k = unsafe { _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()) };
            b0 = _mm_aesenc_si128(b0, k);
            b1 = _mm_aesenc_si128(b1, k);
            b2 = _mm_aesenc_si128(b2, k);
            b3 = _mm_aesenc_si128(b3, k);
            b4 = _mm_aesenc_si128(b4, k);
            b5 = _mm_aesenc_si128(b5, k);
            b6 = _mm_aesenc_si128(b6, k);
            b7 = _mm_aesenc_si128(b7, k);
        }

        // SAFETY: `rks[NR_PLUS_1 - 1]` is 16 bytes.
        let kl = unsafe { _mm_loadu_si128(rks[NR_PLUS_1 - 1].as_ptr().cast::<__m128i>()) };
        let base = chunk8.as_mut_ptr();
        for (i, bi) in [b0, b1, b2, b3, b4, b5, b6, b7].into_iter().enumerate() {
            let ks = _mm_aesenclast_si128(bi, kl);
            // SAFETY: `i * 16 + 16 <= 128`.
            let ptr = unsafe { base.add(i * 16) }.cast::<__m128i>();
            // SAFETY: `ptr` points to 16 bytes inside `chunk8`.
            let pt = unsafe { _mm_loadu_si128(ptr) };
            let ct = _mm_xor_si128(pt, ks);
            // SAFETY: `ptr` points to 16 writable bytes inside `chunk8`.
            unsafe { _mm_storeu_si128(ptr, ct) };
        }
    }

    // SAFETY: `rks[0]` is 16 bytes.
    let k0 = unsafe { _mm_loadu_si128(rks[0].as_ptr().cast::<__m128i>()) };
    // SAFETY: `rks[NR_PLUS_1 - 1]` is 16 bytes.
    let kl = unsafe { _mm_loadu_si128(rks[NR_PLUS_1 - 1].as_ptr().cast::<__m128i>()) };

    let (blocks, tail) = rem.as_chunks_mut::<16>();
    for block in blocks {
        *counter = counter.wrapping_add(1);
        let mut st = _mm_xor_si128(bswap_ctr_sse2(ctr_le), k0);
        ctr_le = _mm_add_epi32(ctr_le, inc1);

        for rk in &rks[1..(NR_PLUS_1 - 1)] {
            // SAFETY: `rk` is 16 bytes.
            let k = unsafe { _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()) };
            st = _mm_aesenc_si128(st, k);
        }

        st = _mm_aesenclast_si128(st, kl);
        let ptr = block.as_mut_ptr().cast::<__m128i>();
        // SAFETY: `block` is 16 bytes.
        let pt = unsafe { _mm_loadu_si128(ptr) };
        let ct = _mm_xor_si128(pt, st);
        // SAFETY: `block` is 16 writable bytes.
        unsafe { _mm_storeu_si128(ptr, ct) };
    }

    if !tail.is_empty() {
        *counter = counter.wrapping_add(1);
        let mut st = _mm_xor_si128(bswap_ctr_sse2(ctr_le), k0);
        for rk in &rks[1..(NR_PLUS_1 - 1)] {
            // SAFETY: `rk` is 16 bytes.
            let k = unsafe { _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()) };
            st = _mm_aesenc_si128(st, k);
        }

        st = _mm_aesenclast_si128(st, kl);
        let mut ks = [0u8; 16];
        // SAFETY: `ks` is 16 writable bytes.
        unsafe { _mm_storeu_si128(ks.as_mut_ptr().cast::<__m128i>(), st) };
        for (d, &s) in tail.iter_mut().zip(ks.iter()) {
            *d ^= s;
        }

        ks.zeroize();
    }
}

/// Hardware `aarch64` `ARMv8` AES single-block encryption.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __carbyne_isa_arm_aes_encrypt_block<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    block: [u8; 16],
) -> [u8; 16] {
    use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
    const {
        assert!(NR_PLUS_1 >= 2);
    }

    // SAFETY: `block` is 16 bytes.
    let mut st = unsafe { vld1q_u8(block.as_ptr()) };
    for rk in rks.iter().take(NR_PLUS_1 - 2) {
        // SAFETY: `rk` is 16 bytes.
        let k = unsafe { vld1q_u8(rk.as_ptr()) };
        st = vaesmcq_u8(vaeseq_u8(st, k));
    }

    // SAFETY: penultimate round key is 16 bytes.
    let k_penult = unsafe { vld1q_u8(rks[NR_PLUS_1 - 2].as_ptr()) };
    st = vaeseq_u8(st, k_penult);
    // SAFETY: final round key is 16 bytes.
    let k_last = unsafe { vld1q_u8(rks[NR_PLUS_1 - 1].as_ptr()) };
    st = veorq_u8(st, k_last);

    let mut out = [0u8; 16];
    // SAFETY: `out` is 16 writable bytes.
    unsafe { vst1q_u8(out.as_mut_ptr(), st) };
    out
}

/// Hardware `aarch64` `ARMv8` AES 8-way pipelined CTR-32 encryption kernel.
///
/// Increments counters in-register via `vaddq_u32` + `vrev32q_u8` and places consecutive
/// `aese`+`aesmc` and final `eor`+`eor` pairs adjacent for `ARMv8` macro-op fusion.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __carbyne_isa_arm_aes_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::aarch64::{
        vaddq_u32, vaeseq_u8, vaesmcq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vld1q_u32,
        vreinterpretq_u8_u32, vreinterpretq_u32_u8, vrev32q_u8, vst1q_u8,
    };

    const {
        assert!(NR_PLUS_1 >= 2);
    }

    let mut rk_vec = [vdupq_n_u8(0); NR_PLUS_1];
    for (dst, rk) in rk_vec.iter_mut().zip(rks.iter()) {
        // SAFETY: `rk` is 16 bytes.
        *dst = unsafe { vld1q_u8(rk.as_ptr()) };
    }

    let mut base_bytes = [0u8; 16];
    base_bytes[..12].copy_from_slice(&iv_prefix);
    // SAFETY: `base_bytes` is 16 bytes.
    let prefix_rev = vrev32q_u8(unsafe { vld1q_u8(base_bytes.as_ptr()) });
    base_bytes.zeroize();

    let inc_arr = [0u32, 0, 0, 1];
    let init_arr = [0u32, 0, 0, *counter];
    // SAFETY: `inc_arr` is a 4-element `u32` array.
    let inc1 = unsafe { vld1q_u32(inc_arr.as_ptr()) };
    // SAFETY: `init_arr` is a 4-element `u32` array.
    let init_vec = unsafe { vld1q_u32(init_arr.as_ptr()) };
    let mut ctr_le = vaddq_u32(vreinterpretq_u32_u8(prefix_rev), init_vec);

    let (chunks8, rem) = buf.as_chunks_mut::<128>();
    for chunk8 in chunks8 {
        *counter = counter.wrapping_add(8);

        let mut b = [vdupq_n_u8(0); 8];
        for slot in &mut b {
            *slot = vrev32q_u8(vreinterpretq_u8_u32(ctr_le));
            ctr_le = vaddq_u32(ctr_le, inc1);
        }

        for &k in &rk_vec[..(NR_PLUS_1 - 2)] {
            b[0] = vaesmcq_u8(vaeseq_u8(b[0], k));
            b[1] = vaesmcq_u8(vaeseq_u8(b[1], k));
            b[2] = vaesmcq_u8(vaeseq_u8(b[2], k));
            b[3] = vaesmcq_u8(vaeseq_u8(b[3], k));
            b[4] = vaesmcq_u8(vaeseq_u8(b[4], k));
            b[5] = vaesmcq_u8(vaeseq_u8(b[5], k));
            b[6] = vaesmcq_u8(vaeseq_u8(b[6], k));
            b[7] = vaesmcq_u8(vaeseq_u8(b[7], k));
        }

        let kp = rk_vec[NR_PLUS_1 - 2];
        let kl = rk_vec[NR_PLUS_1 - 1];
        for (i, bi) in b.iter_mut().enumerate() {
            // SAFETY: `i * 16 + 16 <= 128`.
            let ptr = unsafe { chunk8.as_mut_ptr().add(i * 16) };
            // SAFETY: `ptr` points to 16 bytes inside `chunk8`.
            let pt = unsafe { vld1q_u8(ptr) };
            let s = vaeseq_u8(*bi, kp);
            let ct = veorq_u8(veorq_u8(s, kl), pt);
            // SAFETY: `ptr` points to 16 writable bytes inside `chunk8`.
            unsafe { vst1q_u8(ptr, ct) };
        }
    }

    let (blocks, tail) = rem.as_chunks_mut::<16>();
    for block in blocks {
        *counter = counter.wrapping_add(1);
        let mut st = vrev32q_u8(vreinterpretq_u8_u32(ctr_le));
        ctr_le = vaddq_u32(ctr_le, inc1);
        for &k in &rk_vec[..(NR_PLUS_1 - 2)] {
            st = vaesmcq_u8(vaeseq_u8(st, k));
        }

        let ptr = block.as_mut_ptr();
        // SAFETY: `block` is 16 bytes.
        let pt = unsafe { vld1q_u8(ptr) };
        let s = vaeseq_u8(st, rk_vec[NR_PLUS_1 - 2]);
        let ct = veorq_u8(veorq_u8(s, rk_vec[NR_PLUS_1 - 1]), pt);
        // SAFETY: `block` is 16 writable bytes.
        unsafe { vst1q_u8(ptr, ct) };
    }

    if !tail.is_empty() {
        *counter = counter.wrapping_add(1);
        let mut st = vrev32q_u8(vreinterpretq_u8_u32(ctr_le));
        for &k in &rk_vec[..(NR_PLUS_1 - 2)] {
            st = vaesmcq_u8(vaeseq_u8(st, k));
        }

        st = veorq_u8(vaeseq_u8(st, rk_vec[NR_PLUS_1 - 2]), rk_vec[NR_PLUS_1 - 1]);
        let mut ks = [0u8; 16];
        // SAFETY: `ks` is 16 writable bytes.
        unsafe { vst1q_u8(ks.as_mut_ptr(), st) };
        for (d, &s) in tail.iter_mut().zip(ks.iter()) {
            *d ^= s;
        }

        ks.zeroize();
    }
}

/// Expanded AES-256 key schedule (240-byte round keys + ISA dispatch mask). Automatically zeroized on [`Drop`].
pub struct Aes256 {
    rks: [[u8; 16]; 15],
    features: CpuFeatures,
}

impl core::fmt::Debug for Aes256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aes256").finish_non_exhaustive()
    }
}

impl Zeroize for Aes256 {
    #[inline]
    fn zeroize(&mut self) {
        self.rks.zeroize();
    }
}

impl Drop for Aes256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[inline]
fn pack_round_keys_bs<const N: usize>(rks: &[[u8; 16]; N]) -> [[u64; 8]; N] {
    let mut rks_bs = [[0u64; 8]; N];
    for (dst, rk) in rks_bs.iter_mut().zip(rks.iter()) {
        *dst = pack_round_key(rk);
    }

    rks_bs
}

impl Aes256 {
    pub const KEY_LEN: usize = 32;
    pub const BLOCK_LEN: usize = 16;

    /// Expands a 256-bit AES key using the best detected CPU ISA.
    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    /// Expands a 256-bit AES key with an explicit [`CpuFeatures`] mask.
    #[must_use]
    pub fn with_features(key: &[u8; 32], features: CpuFeatures) -> Self {
        let _dit = crate::dit::DitGuard::enter();
        let features = features.intersection(CpuFeatures::cached());
        let rks = expand_aes256_keys(key);
        Self { rks, features }
    }

    #[inline]
    pub(crate) const fn features(&self) -> CpuFeatures {
        self.features
    }

    /// Encrypts a single 16-byte block.
    #[must_use]
    #[inline]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let _dit = crate::dit::DitGuard::enter();
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_aesni_encrypt_block(&self.rks, block) };
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_arm_aes_encrypt_block(&self.rks, block) };
        }

        let mut rks_bs = pack_round_keys_bs(&self.rks);
        let mut out4 = encrypt_4blocks_portable(&rks_bs, &[block, [0; 16], [0; 16], [0; 16]]);
        rks_bs.zeroize();
        let res = out4[0];
        out4.zeroize();
        res
    }

    /// Encrypts a batch of 16-byte blocks in-place.
    pub fn encrypt_blocks_in_place(&self, blocks: &mut [[u8; 16]]) {
        let _dit = crate::dit::DitGuard::enter();
        if has_hw_aes(self.features) {
            for blk in blocks {
                *blk = self.encrypt_block(*blk);
            }

            return;
        }

        let mut rks_bs = pack_round_keys_bs(&self.rks);
        let (quads, rem) = blocks.as_chunks_mut::<4>();
        for quad in quads {
            *quad = encrypt_4blocks_portable(&rks_bs, quad);
        }

        if !rem.is_empty() {
            let mut pad = [[0u8; 16]; 4];
            for (dst, src) in pad.iter_mut().zip(rem.iter()) {
                *dst = *src;
            }

            let mut enc = encrypt_4blocks_portable(&rks_bs, &pad);
            pad.zeroize();
            for (dst, src) in rem.iter_mut().zip(enc.iter()) {
                *dst = *src;
            }

            enc.zeroize();
        }

        rks_bs.zeroize();
    }

    /// Encrypts `buf` in-place in AES-256-CTR32 mode (`inc32` big-endian counter in bytes 12..16).
    ///
    /// Aborts via `invariant!` if `buf.len() > 2^36` bytes (`> 2^32` blocks in a single call).
    #[allow(unused_mut)]
    pub fn ctr32_xor_in_place(&self, iv_prefix: [u8; 12], mut counter: u32, buf: &mut [u8]) {
        carbyne_sys::invariant!((buf.len() as u64) <= (1u64 << 36));
        if buf.is_empty() {
            return;
        }
        let _dit = crate::dit::DitGuard::enter();

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if buf.len() >= 256 && self.features.contains(AVX512_VAES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_avx512_vaes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if buf.len() >= 256
            && self
                .features
                .contains(CpuFeatures::X86_VAES.union(CpuFeatures::X86_AVX2))
        {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_vaes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_arm_aes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        ctr32_xor_portable(self, iv_prefix, counter, buf);
    }

    /// Single-pass stitched CTR-32 encryption + GHASH computation (eliminates second memory pass).
    pub(crate) fn ctr32_ghash_encrypt_in_place(
        &self,
        ghash: &crate::ghash::GhashTable,
        iv_prefix: [u8; 12],
        counter: u32,
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if buf.len() >= 256 && self.features.contains(AVX512_VAES_VPCLMUL) {
            let mut ctr = counter;
            let total_ct_len = buf.len();
            let mut acc = (0u64, 0u64);
            ghash.absorb_padded_into(self.features, &mut acc, aad);

            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            let done = unsafe {
                __carbyne_isa_avx512_vaes_vpclmul_gcm_crypt::<_, false>(
                    &self.rks,
                    ghash.hp_ref(),
                    iv_prefix,
                    &mut ctr,
                    &mut acc,
                    buf,
                )
            };

            if let Some(tail) = buf.get_mut(done..)
                && !tail.is_empty()
            {
                // SAFETY: `AVX512_VAES_VPCLMUL` implies AES-NI.
                #[allow(unsafe_code)]
                unsafe {
                    __carbyne_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut ctr, tail);
                }

                ghash.absorb_padded_into(self.features, &mut acc, tail);
            }

            return ghash.finalize_gcm_lengths(self.features, acc, aad.len(), total_ct_len);
        }

        self.ctr32_xor_in_place(iv_prefix, counter, buf);
        ghash.hash_gcm_aead(self.features, aad, buf)
    }

    /// Single-pass stitched GHASH + CTR-32 decryption when AVX-512 `VAES+VPCLMULQDQ` is available.
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    pub(crate) fn ctr32_ghash_decrypt_in_place_hw(
        &self,
        ghash: &crate::ghash::GhashTable,
        iv_prefix: [u8; 12],
        counter: u32,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Option<[u8; 16]> {
        if buf.len() < 256 || !self.features.contains(AVX512_VAES_VPCLMUL) {
            return None;
        }

        let mut ctr = counter;
        let total_ct_len = buf.len();
        let mut acc = (0u64, 0u64);
        ghash.absorb_padded_into(self.features, &mut acc, aad);

        // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
        #[allow(unsafe_code)]
        let done = unsafe {
            __carbyne_isa_avx512_vaes_vpclmul_gcm_crypt::<_, true>(
                &self.rks,
                ghash.hp_ref(),
                iv_prefix,
                &mut ctr,
                &mut acc,
                buf,
            )
        };

        if let Some(tail) = buf.get_mut(done..)
            && !tail.is_empty()
        {
            ghash.absorb_padded_into(self.features, &mut acc, tail);
            // SAFETY: `AVX512_VAES_VPCLMUL` implies AES-NI.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut ctr, tail);
            }
        }

        Some(ghash.finalize_gcm_lengths(self.features, acc, aad.len(), total_ct_len))
    }
}

/// Expanded AES-128 key schedule. Automatically zeroized on [`Drop`].
pub struct Aes128 {
    rks: [[u8; 16]; 11],
    features: CpuFeatures,
}

impl core::fmt::Debug for Aes128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aes128").finish_non_exhaustive()
    }
}

impl Zeroize for Aes128 {
    #[inline]
    fn zeroize(&mut self) {
        self.rks.zeroize();
    }
}

impl Drop for Aes128 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Aes128 {
    pub const KEY_LEN: usize = 16;
    pub const BLOCK_LEN: usize = 16;

    /// Expands a 128-bit AES key using the best detected CPU ISA.
    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 16]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    /// Expands a 128-bit AES key with an explicit [`CpuFeatures`] mask.
    #[must_use]
    pub fn with_features(key: &[u8; 16], features: CpuFeatures) -> Self {
        let _dit = crate::dit::DitGuard::enter();
        let features = features.intersection(CpuFeatures::cached());
        let rks = expand_aes128_keys(key);
        Self { rks, features }
    }

    #[inline]
    pub(crate) const fn features(&self) -> CpuFeatures {
        self.features
    }

    /// Encrypts a single 16-byte block.
    #[must_use]
    #[inline]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let _dit = crate::dit::DitGuard::enter();
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_aesni_encrypt_block(&self.rks, block) };
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_arm_aes_encrypt_block(&self.rks, block) };
        }

        let mut rks_bs = pack_round_keys_bs(&self.rks);
        let mut out4 = encrypt_4blocks_portable(&rks_bs, &[block, [0; 16], [0; 16], [0; 16]]);
        rks_bs.zeroize();
        let res = out4[0];
        out4.zeroize();
        res
    }

    /// Encrypts a batch of 16-byte blocks in-place.
    pub fn encrypt_blocks_in_place(&self, blocks: &mut [[u8; 16]]) {
        let _dit = crate::dit::DitGuard::enter();
        if has_hw_aes(self.features) {
            for blk in blocks {
                *blk = self.encrypt_block(*blk);
            }

            return;
        }

        let mut rks_bs = pack_round_keys_bs(&self.rks);
        let (quads, rem) = blocks.as_chunks_mut::<4>();
        for quad in quads {
            *quad = encrypt_4blocks_portable(&rks_bs, quad);
        }

        if !rem.is_empty() {
            let mut pad = [[0u8; 16]; 4];
            for (dst, src) in pad.iter_mut().zip(rem.iter()) {
                *dst = *src;
            }

            let mut enc = encrypt_4blocks_portable(&rks_bs, &pad);
            pad.zeroize();
            for (dst, src) in rem.iter_mut().zip(enc.iter()) {
                *dst = *src;
            }

            enc.zeroize();
        }

        rks_bs.zeroize();
    }

    /// Encrypts `buf` in-place in AES-128-CTR32 mode.
    ///
    /// Aborts via `invariant!` if `buf.len() > 2^36` bytes (`> 2^32` blocks in a single call).
    #[allow(unused_mut)]
    pub fn ctr32_xor_in_place(&self, iv_prefix: [u8; 12], mut counter: u32, buf: &mut [u8]) {
        carbyne_sys::invariant!((buf.len() as u64) <= (1u64 << 36));
        if buf.is_empty() {
            return;
        }
        let _dit = crate::dit::DitGuard::enter();

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if buf.len() >= 256 && self.features.contains(AVX512_VAES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_avx512_vaes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if buf.len() >= 256
            && self
                .features
                .contains(CpuFeatures::X86_VAES.union(CpuFeatures::X86_AVX2))
        {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_vaes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_arm_aes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }

            return;
        }

        ctr32_xor_portable_128(self, iv_prefix, counter, buf);
    }

    /// Single-pass stitched CTR-32 encryption + GHASH computation (eliminates second memory pass).
    pub(crate) fn ctr32_ghash_encrypt_in_place(
        &self,
        ghash: &crate::ghash::GhashTable,
        iv_prefix: [u8; 12],
        counter: u32,
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if buf.len() >= 256 && self.features.contains(AVX512_VAES_VPCLMUL) {
            let mut ctr = counter;
            let total_ct_len = buf.len();
            let mut acc = (0u64, 0u64);
            ghash.absorb_padded_into(self.features, &mut acc, aad);

            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            let done = unsafe {
                __carbyne_isa_avx512_vaes_vpclmul_gcm_crypt::<_, false>(
                    &self.rks,
                    ghash.hp_ref(),
                    iv_prefix,
                    &mut ctr,
                    &mut acc,
                    buf,
                )
            };

            if let Some(tail) = buf.get_mut(done..)
                && !tail.is_empty()
            {
                // SAFETY: `AVX512_VAES_VPCLMUL` implies AES-NI.
                #[allow(unsafe_code)]
                unsafe {
                    __carbyne_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut ctr, tail);
                }

                ghash.absorb_padded_into(self.features, &mut acc, tail);
            }

            return ghash.finalize_gcm_lengths(self.features, acc, aad.len(), total_ct_len);
        }

        self.ctr32_xor_in_place(iv_prefix, counter, buf);
        ghash.hash_gcm_aead(self.features, aad, buf)
    }

    /// Single-pass stitched GHASH + CTR-32 decryption when AVX-512 `VAES+VPCLMULQDQ` is available.
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    pub(crate) fn ctr32_ghash_decrypt_in_place_hw(
        &self,
        ghash: &crate::ghash::GhashTable,
        iv_prefix: [u8; 12],
        counter: u32,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Option<[u8; 16]> {
        if buf.len() < 256 || !self.features.contains(AVX512_VAES_VPCLMUL) {
            return None;
        }

        let mut ctr = counter;
        let total_ct_len = buf.len();
        let mut acc = (0u64, 0u64);
        ghash.absorb_padded_into(self.features, &mut acc, aad);

        // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
        #[allow(unsafe_code)]
        let done = unsafe {
            __carbyne_isa_avx512_vaes_vpclmul_gcm_crypt::<_, true>(
                &self.rks,
                ghash.hp_ref(),
                iv_prefix,
                &mut ctr,
                &mut acc,
                buf,
            )
        };

        if let Some(tail) = buf.get_mut(done..)
            && !tail.is_empty()
        {
            ghash.absorb_padded_into(self.features, &mut acc, tail);
            // SAFETY: `AVX512_VAES_VPCLMUL` implies AES-NI.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut ctr, tail);
            }
        }

        Some(ghash.finalize_gcm_lengths(self.features, acc, aad.len(), total_ct_len))
    }
}

#[inline]
const fn has_hw_aes(features: CpuFeatures) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    {
        features.contains(CpuFeatures::X86_AES)
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    {
        features.contains(CpuFeatures::ARM_AES)
    }

    #[cfg(any(miri, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        let _ = features;
        false
    }
}

fn ctr32_xor_portable(cipher: &Aes256, iv_prefix: [u8; 12], mut counter: u32, buf: &mut [u8]) {
    let use_hw = has_hw_aes(cipher.features);
    if use_hw {
        let mut ctr = [0u8; 16];
        ctr[..12].copy_from_slice(&iv_prefix);
        let mut rest = buf;

        while !rest.is_empty() {
            ctr[12..16].copy_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
            let mut ks = cipher.encrypt_block(ctr);
            let take = rest.len().min(16);

            if let (Some(dst), Some(src)) = (rest.get_mut(..take), ks.get(..take)) {
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    *d ^= s;
                }
            }

            ks.zeroize();
            rest = rest.get_mut(take..).unwrap_or(&mut []);
        }

        return;
    }

    // 4-block parallel bitsliced CTR!
    let mut rks_bs = pack_round_keys_bs(&cipher.rks);
    let mut ctrs = [[0u8; 16]; 4];
    for c in &mut ctrs {
        c[..12].copy_from_slice(&iv_prefix);
    }

    let (batches, mut tail) = buf.as_chunks_mut::<64>();
    for batch in batches {
        for (i, c) in ctrs.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let ci = counter.wrapping_add(i as u32);
            c[12..16].copy_from_slice(&ci.to_be_bytes());
        }

        counter = counter.wrapping_add(4);
        let mut ks = encrypt_4blocks_portable(&rks_bs, &ctrs);
        for (blk_idx, ks_blk) in ks.iter().enumerate() {
            if let Some(dst) = batch.get_mut(blk_idx * 16..blk_idx * 16 + 16) {
                for (d, &s) in dst.iter_mut().zip(ks_blk.iter()) {
                    *d ^= s;
                }
            }
        }

        ks.zeroize();
    }

    if !tail.is_empty() {
        for (i, c) in ctrs.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let ci = counter.wrapping_add(i as u32);
            c[12..16].copy_from_slice(&ci.to_be_bytes());
        }

        let mut ks = encrypt_4blocks_portable(&rks_bs, &ctrs);
        for ks_blk in &ks {
            if tail.is_empty() {
                break;
            }

            let take = tail.len().min(16);
            if let (Some(dst), Some(src)) = (tail.get_mut(..take), ks_blk.get(..take)) {
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    *d ^= s;
                }
            }

            tail = tail.get_mut(take..).unwrap_or(&mut []);
        }

        ks.zeroize();
    }

    ctrs.zeroize();
    rks_bs.zeroize();
}

fn ctr32_xor_portable_128(cipher: &Aes128, iv_prefix: [u8; 12], mut counter: u32, buf: &mut [u8]) {
    let use_hw = has_hw_aes(cipher.features);
    if use_hw {
        let mut ctr = [0u8; 16];
        ctr[..12].copy_from_slice(&iv_prefix);
        let mut rest = buf;

        while !rest.is_empty() {
            ctr[12..16].copy_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
            let mut ks = cipher.encrypt_block(ctr);
            let take = rest.len().min(16);

            if let (Some(dst), Some(src)) = (rest.get_mut(..take), ks.get(..take)) {
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    *d ^= s;
                }
            }

            ks.zeroize();
            rest = rest.get_mut(take..).unwrap_or(&mut []);
        }

        return;
    }

    let mut rks_bs = pack_round_keys_bs(&cipher.rks);
    let mut ctrs = [[0u8; 16]; 4];
    for c in &mut ctrs {
        c[..12].copy_from_slice(&iv_prefix);
    }

    let (batches, mut tail) = buf.as_chunks_mut::<64>();
    for batch in batches {
        for (i, c) in ctrs.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let ci = counter.wrapping_add(i as u32);
            c[12..16].copy_from_slice(&ci.to_be_bytes());
        }

        counter = counter.wrapping_add(4);
        let mut ks = encrypt_4blocks_portable(&rks_bs, &ctrs);
        for (blk_idx, ks_blk) in ks.iter().enumerate() {
            if let Some(dst) = batch.get_mut(blk_idx * 16..blk_idx * 16 + 16) {
                for (d, &s) in dst.iter_mut().zip(ks_blk.iter()) {
                    *d ^= s;
                }
            }
        }

        ks.zeroize();
    }

    if !tail.is_empty() {
        for (i, c) in ctrs.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let ci = counter.wrapping_add(i as u32);
            c[12..16].copy_from_slice(&ci.to_be_bytes());
        }

        let mut ks = encrypt_4blocks_portable(&rks_bs, &ctrs);
        for ks_blk in &ks {
            if tail.is_empty() {
                break;
            }

            let take = tail.len().min(16);
            if let (Some(dst), Some(src)) = (tail.get_mut(..take), ks_blk.get(..take)) {
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    *d ^= s;
                }
            }

            tail = tail.get_mut(take..).unwrap_or(&mut []);
        }

        ks.zeroize();
    }

    ctrs.zeroize();
    rks_bs.zeroize();
}
