//! FIPS 197 AES-128 and AES-256 block ciphers and CTR mode.
//!
//! - Portable implementation uses 4-block `u64` bitslicing with the Boyar-Peralta algebraic
//!   S-box circuit (ZERO lookup tables, 100% cache-timing immune, zero `unsafe`).
//! - Hardware acceleration uses `AES-NI` (`x86_64`) and `ARMv8 AES` (`aarch64`) inside
//!   runtime-dispatched `.rcore_isa` routines, verified bit-identical to the portable kernel.

use rcore_sys::CpuFeatures;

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
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_aesni_encrypt_block<const NR_PLUS_1: usize>(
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

/// Hardware `x86_64` VAES + AVX2 16-block (`256`-byte) pipelined CTR-32 encryption kernel.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "vaes,avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_ptr_alignment,
    clippy::cast_possible_wrap
)]
unsafe fn __rcore_isa_vaes_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm256_add_epi32, _mm256_aesenc_epi128,
        _mm256_aesenclast_epi128, _mm256_broadcastsi128_si256, _mm256_loadu_si256,
        _mm256_set_epi32, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_storeu_si256,
        _mm256_xor_si256,
    };
    const {
        assert!(NR_PLUS_1 >= 2);
    }

    let mut rk_vec = [_mm256_setzero_si256(); NR_PLUS_1];
    for (dst, rk) in rk_vec.iter_mut().zip(rks.iter()) {
        // SAFETY: `rk` is 16 bytes.
        let k128 = unsafe { _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()) };
        *dst = _mm256_broadcastsi128_si256(k128);
    }

    let mut base_le_ctr = [0u8; 16];
    base_le_ctr[..12].copy_from_slice(&iv_prefix);
    // SAFETY: `base_le_ctr` is 16 bytes.
    let prefix256 = _mm256_broadcastsi128_si256(unsafe {
        _mm_loadu_si128(base_le_ctr.as_ptr().cast::<__m128i>())
    });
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

    let (chunks16, rem) = buf.as_chunks_mut::<256>();
    for chunk16 in chunks16 {
        let c = *counter;
        *counter = c.wrapping_add(16);

        let mut b = [_mm256_setzero_si256(); 8];
        for (i, slot) in b.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let c0 = c.wrapping_add((2 * i) as u32) as i32;
            #[allow(clippy::cast_possible_truncation)]
            let c1 = c.wrapping_add((2 * i + 1) as u32) as i32;
            let addend = _mm256_set_epi32(c1, 0, 0, 0, c0, 0, 0, 0);
            let v = _mm256_shuffle_epi8(_mm256_add_epi32(prefix256, addend), bswap_ctr);
            *slot = _mm256_xor_si256(v, rk_vec[0]);
        }

        for &k in &rk_vec[1..(NR_PLUS_1 - 1)] {
            b[0] = _mm256_aesenc_epi128(b[0], k);
            b[1] = _mm256_aesenc_epi128(b[1], k);
            b[2] = _mm256_aesenc_epi128(b[2], k);
            b[3] = _mm256_aesenc_epi128(b[3], k);
            b[4] = _mm256_aesenc_epi128(b[4], k);
            b[5] = _mm256_aesenc_epi128(b[5], k);
            b[6] = _mm256_aesenc_epi128(b[6], k);
            b[7] = _mm256_aesenc_epi128(b[7], k);
        }
        let kl = rk_vec[NR_PLUS_1 - 1];
        for (i, bi) in b.iter_mut().enumerate() {
            *bi = _mm256_aesenclast_epi128(*bi, kl);
            // SAFETY: `i * 32 + 32 <= 256`.
            let ptr = unsafe { chunk16.as_mut_ptr().add(i * 32) }.cast::<__m256i>();
            // SAFETY: `ptr` points to 32 bytes inside `chunk16`.
            let pt = unsafe { _mm256_loadu_si256(ptr) };
            let ct = _mm256_xor_si256(pt, *bi);
            // SAFETY: `ptr` points to 32 writable bytes inside `chunk16`.
            unsafe { _mm256_storeu_si256(ptr, ct) };
        }
    }

    if !rem.is_empty() {
        // SAFETY: VAES implies AES-NI.
        unsafe {
            __rcore_isa_aesni_ctr32_xor(rks, iv_prefix, counter, rem);
        }
    }
}

/// Hardware `x86_64` AES-NI 8-way pipelined CTR-32 encryption kernel (`inc32` big-endian counter).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_aesni_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };
    const {
        assert!(NR_PLUS_1 >= 2);
    }

    let mut rk_vec = [core::arch::x86_64::_mm_setzero_si128(); NR_PLUS_1];
    for (dst, rk) in rk_vec.iter_mut().zip(rks.iter()) {
        // SAFETY: `rk` is 16 bytes.
        *dst = unsafe { _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()) };
    }

    let mut ctr_block = [0u8; 16];
    ctr_block[..12].copy_from_slice(&iv_prefix);

    // 8-way interleaved AES-NI hides the 4-cycle `aesenc` latency completely.
    let (chunks8, rem) = buf.as_chunks_mut::<128>();
    for chunk8 in chunks8 {
        let c = *counter;
        *counter = c.wrapping_add(8);

        let mut b = [core::arch::x86_64::_mm_setzero_si128(); 8];
        for (i, slot) in b.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let ci = c.wrapping_add(i as u32);
            ctr_block[12..16].copy_from_slice(&ci.to_be_bytes());
            // SAFETY: `ctr_block` is 16 bytes.
            let v = unsafe { _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>()) };
            *slot = _mm_xor_si128(v, rk_vec[0]);
        }

        for &k in &rk_vec[1..(NR_PLUS_1 - 1)] {
            b[0] = _mm_aesenc_si128(b[0], k);
            b[1] = _mm_aesenc_si128(b[1], k);
            b[2] = _mm_aesenc_si128(b[2], k);
            b[3] = _mm_aesenc_si128(b[3], k);
            b[4] = _mm_aesenc_si128(b[4], k);
            b[5] = _mm_aesenc_si128(b[5], k);
            b[6] = _mm_aesenc_si128(b[6], k);
            b[7] = _mm_aesenc_si128(b[7], k);
        }
        let kl = rk_vec[NR_PLUS_1 - 1];
        for (i, bi) in b.iter_mut().enumerate() {
            *bi = _mm_aesenclast_si128(*bi, kl);
            // SAFETY: `i * 16 + 16 <= 128`.
            let ptr = unsafe { chunk8.as_mut_ptr().add(i * 16) }.cast::<__m128i>();
            // SAFETY: `ptr` points to 16 bytes inside `chunk8`.
            let pt = unsafe { _mm_loadu_si128(ptr) };
            let ct = _mm_xor_si128(pt, *bi);
            // SAFETY: `ptr` points to 16 writable bytes inside `chunk8`.
            unsafe { _mm_storeu_si128(ptr, ct) };
        }
    }

    let (blocks, tail) = rem.as_chunks_mut::<16>();
    for block in blocks {
        let c = *counter;
        *counter = c.wrapping_add(1);
        ctr_block[12..16].copy_from_slice(&c.to_be_bytes());
        // SAFETY: `ctr_block` is 16 bytes.
        let mut st = _mm_xor_si128(
            unsafe { _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>()) },
            rk_vec[0],
        );
        for &k in &rk_vec[1..(NR_PLUS_1 - 1)] {
            st = _mm_aesenc_si128(st, k);
        }
        st = _mm_aesenclast_si128(st, rk_vec[NR_PLUS_1 - 1]);
        let ptr = block.as_mut_ptr().cast::<__m128i>();
        // SAFETY: `block` is 16 bytes.
        let pt = unsafe { _mm_loadu_si128(ptr) };
        let ct = _mm_xor_si128(pt, st);
        // SAFETY: `block` is 16 writable bytes.
        unsafe { _mm_storeu_si128(ptr, ct) };
    }

    if !tail.is_empty() {
        let c = *counter;
        *counter = c.wrapping_add(1);
        ctr_block[12..16].copy_from_slice(&c.to_be_bytes());
        // SAFETY: `ctr_block` is 16 bytes.
        let mut st = _mm_xor_si128(
            unsafe { _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>()) },
            rk_vec[0],
        );
        for &k in &rk_vec[1..(NR_PLUS_1 - 1)] {
            st = _mm_aesenc_si128(st, k);
        }
        st = _mm_aesenclast_si128(st, rk_vec[NR_PLUS_1 - 1]);
        let mut ks = [0u8; 16];
        // SAFETY: `ks` is 16 writable bytes.
        unsafe { _mm_storeu_si128(ks.as_mut_ptr().cast::<__m128i>(), st) };
        for (d, &s) in tail.iter_mut().zip(ks.iter()) {
            *d ^= s;
        }
        ks.zeroize();
    }
    ctr_block.zeroize();
}

/// Hardware `aarch64` `ARMv8` AES single-block encryption.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __rcore_isa_arm_aes_encrypt_block<const NR_PLUS_1: usize>(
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
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __rcore_isa_arm_aes_ctr32_xor<const NR_PLUS_1: usize>(
    rks: &[[u8; 16]; NR_PLUS_1],
    iv_prefix: [u8; 12],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vst1q_u8};
    const {
        assert!(NR_PLUS_1 >= 2);
    }

    let mut rk_vec = [vdupq_n_u8(0); NR_PLUS_1];
    for (dst, rk) in rk_vec.iter_mut().zip(rks.iter()) {
        // SAFETY: `rk` is 16 bytes.
        *dst = unsafe { vld1q_u8(rk.as_ptr()) };
    }

    let mut ctr_block = [0u8; 16];
    ctr_block[..12].copy_from_slice(&iv_prefix);

    let (chunks8, rem) = buf.as_chunks_mut::<128>();
    for chunk8 in chunks8 {
        let c = *counter;
        *counter = c.wrapping_add(8);

        let mut b = [vdupq_n_u8(0); 8];
        for (i, slot) in b.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let ci = c.wrapping_add(i as u32);
            ctr_block[12..16].copy_from_slice(&ci.to_be_bytes());
            // SAFETY: `ctr_block` is 16 bytes.
            *slot = unsafe { vld1q_u8(ctr_block.as_ptr()) };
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
            let ks = veorq_u8(vaeseq_u8(*bi, kp), kl);
            // SAFETY: `i * 16 + 16 <= 128`.
            let ptr = unsafe { chunk8.as_mut_ptr().add(i * 16) };
            // SAFETY: `ptr` points to 16 bytes inside `chunk8`.
            let pt = unsafe { vld1q_u8(ptr) };
            let ct = veorq_u8(pt, ks);
            // SAFETY: `ptr` points to 16 writable bytes inside `chunk8`.
            unsafe { vst1q_u8(ptr, ct) };
        }
    }

    let (blocks, tail) = rem.as_chunks_mut::<16>();
    for block in blocks {
        let c = *counter;
        *counter = c.wrapping_add(1);
        ctr_block[12..16].copy_from_slice(&c.to_be_bytes());
        // SAFETY: `ctr_block` is 16 bytes.
        let mut st = unsafe { vld1q_u8(ctr_block.as_ptr()) };
        for &k in &rk_vec[..(NR_PLUS_1 - 2)] {
            st = vaesmcq_u8(vaeseq_u8(st, k));
        }
        st = veorq_u8(vaeseq_u8(st, rk_vec[NR_PLUS_1 - 2]), rk_vec[NR_PLUS_1 - 1]);
        let ptr = block.as_mut_ptr();
        // SAFETY: `block` is 16 bytes.
        let pt = unsafe { vld1q_u8(ptr) };
        let ct = veorq_u8(pt, st);
        // SAFETY: `block` is 16 writable bytes.
        unsafe { vst1q_u8(ptr, ct) };
    }

    if !tail.is_empty() {
        let c = *counter;
        *counter = c.wrapping_add(1);
        ctr_block[12..16].copy_from_slice(&c.to_be_bytes());
        // SAFETY: `ctr_block` is 16 bytes.
        let mut st = unsafe { vld1q_u8(ctr_block.as_ptr()) };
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
    ctr_block.zeroize();
}

/// Expanded AES-256 key schedule (both byte round keys for hardware AES and bitsliced round keys
/// for constant-time portable execution). Automatically zeroized on [`Drop`].
pub struct Aes256 {
    rks: [[u8; 16]; 15],
    rks_bs: [[u64; 8]; 15],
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
        self.rks_bs.zeroize();
    }
}

impl Drop for Aes256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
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
        let features = features.intersection(CpuFeatures::cached());
        let rks = expand_aes256_keys(key);
        let mut rks_bs = [[0u64; 8]; 15];
        // Skip bitsliced key packing when hardware AES is active (saves key-setup time).
        let use_hw = has_hw_aes(features);
        if !use_hw {
            for (dst, rk) in rks_bs.iter_mut().zip(rks.iter()) {
                *dst = pack_round_key(rk);
            }
        }
        Self {
            rks,
            rks_bs,
            features,
        }
    }

    /// Encrypts a single 16-byte block.
    #[must_use]
    #[inline]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __rcore_isa_aesni_encrypt_block(&self.rks, block) };
        }
        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __rcore_isa_arm_aes_encrypt_block(&self.rks, block) };
        }
        let mut out4 = encrypt_4blocks_portable(&self.rks_bs, &[block, [0; 16], [0; 16], [0; 16]]);
        let res = out4[0];
        out4.zeroize();
        res
    }

    /// Encrypts a batch of 16-byte blocks in-place.
    pub fn encrypt_blocks_in_place(&self, blocks: &mut [[u8; 16]]) {
        if has_hw_aes(self.features) {
            for blk in blocks {
                *blk = self.encrypt_block(*blk);
            }
            return;
        }
        let (quads, rem) = blocks.as_chunks_mut::<4>();
        for quad in quads {
            *quad = encrypt_4blocks_portable(&self.rks_bs, quad);
        }
        if !rem.is_empty() {
            let mut pad = [[0u8; 16]; 4];
            for (dst, src) in pad.iter_mut().zip(rem.iter()) {
                *dst = *src;
            }
            let mut enc = encrypt_4blocks_portable(&self.rks_bs, &pad);
            pad.zeroize();
            for (dst, src) in rem.iter_mut().zip(enc.iter()) {
                *dst = *src;
            }
            enc.zeroize();
        }
    }

    /// Encrypts `buf` in-place in AES-256-CTR32 mode (`inc32` big-endian counter in bytes 12..16).
    ///
    /// Aborts via `invariant!` if `buf.len() > 2^36` bytes (`> 2^32` blocks in a single call).
    #[allow(unused_mut)]
    pub fn ctr32_xor_in_place(&self, iv_prefix: [u8; 12], mut counter: u32, buf: &mut [u8]) {
        rcore_sys::invariant!((buf.len() as u64) <= (1u64 << 36));
        if buf.is_empty() {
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
                __rcore_isa_vaes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_arm_aes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }
            return;
        }

        ctr32_xor_portable(self, iv_prefix, counter, buf);
    }
}

/// Expanded AES-128 key schedule. Automatically zeroized on [`Drop`].
pub struct Aes128 {
    rks: [[u8; 16]; 11],
    rks_bs: [[u64; 8]; 11],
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
        self.rks_bs.zeroize();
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
        let features = features.intersection(CpuFeatures::cached());
        let rks = expand_aes128_keys(key);
        let mut rks_bs = [[0u64; 8]; 11];
        let use_hw = has_hw_aes(features);
        if !use_hw {
            for (dst, rk) in rks_bs.iter_mut().zip(rks.iter()) {
                *dst = pack_round_key(rk);
            }
        }
        Self {
            rks,
            rks_bs,
            features,
        }
    }

    /// Encrypts a single 16-byte block.
    #[must_use]
    #[inline]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __rcore_isa_aesni_encrypt_block(&self.rks, block) };
        }
        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            return unsafe { __rcore_isa_arm_aes_encrypt_block(&self.rks, block) };
        }
        let mut out4 = encrypt_4blocks_portable(&self.rks_bs, &[block, [0; 16], [0; 16], [0; 16]]);
        let res = out4[0];
        out4.zeroize();
        res
    }

    /// Encrypts a batch of 16-byte blocks in-place.
    pub fn encrypt_blocks_in_place(&self, blocks: &mut [[u8; 16]]) {
        if has_hw_aes(self.features) {
            for blk in blocks {
                *blk = self.encrypt_block(*blk);
            }
            return;
        }
        let (quads, rem) = blocks.as_chunks_mut::<4>();
        for quad in quads {
            *quad = encrypt_4blocks_portable(&self.rks_bs, quad);
        }
        if !rem.is_empty() {
            let mut pad = [[0u8; 16]; 4];
            for (dst, src) in pad.iter_mut().zip(rem.iter()) {
                *dst = *src;
            }
            let mut enc = encrypt_4blocks_portable(&self.rks_bs, &pad);
            pad.zeroize();
            for (dst, src) in rem.iter_mut().zip(enc.iter()) {
                *dst = *src;
            }
            enc.zeroize();
        }
    }

    /// Encrypts `buf` in-place in AES-128-CTR32 mode.
    ///
    /// Aborts via `invariant!` if `buf.len() > 2^36` bytes (`> 2^32` blocks in a single call).
    #[allow(unused_mut)]
    pub fn ctr32_xor_in_place(&self, iv_prefix: [u8; 12], mut counter: u32, buf: &mut [u8]) {
        rcore_sys::invariant!((buf.len() as u64) <= (1u64 << 36));
        if buf.is_empty() {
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
                __rcore_isa_vaes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self.features.contains(CpuFeatures::X86_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_aesni_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_AES) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_arm_aes_ctr32_xor(&self.rks, iv_prefix, &mut counter, buf);
            }
            return;
        }

        ctr32_xor_portable_128(self, iv_prefix, counter, buf);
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
        let mut ks = encrypt_4blocks_portable(&cipher.rks_bs, &ctrs);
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
        let mut ks = encrypt_4blocks_portable(&cipher.rks_bs, &ctrs);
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
        let mut ks = encrypt_4blocks_portable(&cipher.rks_bs, &ctrs);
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
        let mut ks = encrypt_4blocks_portable(&cipher.rks_bs, &ctrs);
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
}
