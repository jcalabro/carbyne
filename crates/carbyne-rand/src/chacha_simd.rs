//! Baseline SIMD `ChaCha8` multi-block generators (`x86-64-v1` SSE2 and `aarch64` NEON).
//!
//! Uses 4-block word-sliced SIMD for 256-byte chunks and 1-block row-parallel SIMD for remaining
//! 64-byte blocks. Value-only intrinsics execute inside safe `#[target_feature]` functions with a
//! single `unsafe` entry boundary per architecture, and are exercised directly under Miri.

#[cfg(target_arch = "x86_64")]
mod imp {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_add_epi64, _mm_cvtsi128_si64, _mm_or_si128, _mm_set_epi32,
        _mm_set_epi64x, _mm_set1_epi32, _mm_shuffle_epi32, _mm_shufflehi_epi16,
        _mm_shufflelo_epi16, _mm_slli_epi32, _mm_srli_epi32, _mm_srli_si128, _mm_unpackhi_epi32,
        _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128,
    };

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rotl16(v: __m128i) -> __m128i {
        _mm_shufflehi_epi16::<0xb1>(_mm_shufflelo_epi16::<0xb1>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rotl12(v: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<12>(v), _mm_srli_epi32::<20>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rotl8(v: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<8>(v), _mm_srli_epi32::<24>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rotl7(v: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<7>(v), _mm_srli_epi32::<25>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn qr(
        mut a: __m128i,
        mut b: __m128i,
        mut c: __m128i,
        mut d: __m128i,
    ) -> (__m128i, __m128i, __m128i, __m128i) {
        a = _mm_add_epi32(a, b);
        d = rotl16(_mm_xor_si128(d, a));
        c = _mm_add_epi32(c, d);
        b = rotl12(_mm_xor_si128(b, c));
        a = _mm_add_epi32(a, b);
        d = rotl8(_mm_xor_si128(d, a));
        c = _mm_add_epi32(c, d);
        b = rotl7(_mm_xor_si128(b, c));
        (a, b, c, d)
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn double_round4(
        mut s0: __m128i,
        mut s1: __m128i,
        mut s2: __m128i,
        mut s3: __m128i,
        mut s4: __m128i,
        mut s5: __m128i,
        mut s6: __m128i,
        mut s7: __m128i,
        mut s8: __m128i,
        mut s9: __m128i,
        mut s10: __m128i,
        mut s11: __m128i,
        mut s12: __m128i,
        mut s13: __m128i,
        mut s14: __m128i,
        mut s15: __m128i,
    ) -> [__m128i; 16] {
        (s0, s4, s8, s12) = qr(s0, s4, s8, s12);
        (s1, s5, s9, s13) = qr(s1, s5, s9, s13);
        (s2, s6, s10, s14) = qr(s2, s6, s10, s14);
        (s3, s7, s11, s15) = qr(s3, s7, s11, s15);
        (s0, s5, s10, s15) = qr(s0, s5, s10, s15);
        (s1, s6, s11, s12) = qr(s1, s6, s11, s12);
        (s2, s7, s8, s13) = qr(s2, s7, s8, s13);
        (s3, s4, s9, s14) = qr(s3, s4, s9, s14);
        [
            s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
        ]
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn transpose4x4(
        w0: __m128i,
        w1: __m128i,
        w2: __m128i,
        w3: __m128i,
    ) -> (__m128i, __m128i, __m128i, __m128i) {
        let t0 = _mm_unpacklo_epi32(w0, w1);
        let t1 = _mm_unpacklo_epi32(w2, w3);
        let t2 = _mm_unpackhi_epi32(w0, w1);
        let t3 = _mm_unpackhi_epi32(w2, w3);

        (
            _mm_unpacklo_epi64(t0, t1),
            _mm_unpackhi_epi64(t0, t1),
            _mm_unpacklo_epi64(t2, t3),
            _mm_unpackhi_epi64(t2, t3),
        )
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn store128_le(v: __m128i) -> [u8; 16] {
        let lo = _mm_cvtsi128_si64(v).cast_unsigned().to_le_bytes();
        let hi = _mm_cvtsi128_si64(_mm_srli_si128::<8>(v))
            .cast_unsigned()
            .to_le_bytes();
        [
            lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3],
            hi[4], hi[5], hi[6], hi[7],
        ]
    }

    #[target_feature(enable = "sse2")]
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    fn fill_blocks_sse2(key: &[u32; 8], mut counter: u64, stream: u64, dest: &mut [u8]) -> u64 {
        let s_lo = (stream as u32).cast_signed();
        let s_hi = ((stream >> 32) as u32).cast_signed();
        let [k0, k1, k2, k3, k4, k5, k6, k7] = *key;

        let (quads, rem) = dest.as_chunks_mut::<256>();
        if !quads.is_empty() {
            let i0 = _mm_set1_epi32(0x6170_7865);
            let i1 = _mm_set1_epi32(0x3320_646e);
            let i2 = _mm_set1_epi32(0x7962_2d32);
            let i3 = _mm_set1_epi32(0x6b20_6574);
            let i4 = _mm_set1_epi32(k0.cast_signed());
            let i5 = _mm_set1_epi32(k1.cast_signed());
            let i6 = _mm_set1_epi32(k2.cast_signed());
            let i7 = _mm_set1_epi32(k3.cast_signed());
            let i8 = _mm_set1_epi32(k4.cast_signed());
            let i9 = _mm_set1_epi32(k5.cast_signed());
            let i10 = _mm_set1_epi32(k6.cast_signed());
            let i11 = _mm_set1_epi32(k7.cast_signed());
            let i14 = _mm_set1_epi32(s_lo);
            let i15 = _mm_set1_epi32(s_hi);
            let step4 = _mm_set_epi64x(4, 4);

            let mut ctr01 =
                _mm_set_epi64x(counter.wrapping_add(1).cast_signed(), counter.cast_signed());
            let mut ctr23 = _mm_set_epi64x(
                counter.wrapping_add(3).cast_signed(),
                counter.wrapping_add(2).cast_signed(),
            );

            for quad in quads {
                let lo02 = _mm_unpacklo_epi32(ctr01, ctr23);
                let hi13 = _mm_unpackhi_epi32(ctr01, ctr23);
                let i12 = _mm_unpacklo_epi32(lo02, hi13);
                let i13 = _mm_unpackhi_epi32(lo02, hi13);

                ctr01 = _mm_add_epi64(ctr01, step4);
                ctr23 = _mm_add_epi64(ctr23, step4);
                counter = counter.wrapping_add(4);

                let mut st = [
                    i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15,
                ];

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                let (r0_b0, r0_b1, r0_b2, r0_b3) = transpose4x4(
                    _mm_add_epi32(st[0], i0),
                    _mm_add_epi32(st[1], i1),
                    _mm_add_epi32(st[2], i2),
                    _mm_add_epi32(st[3], i3),
                );

                let (r1_b0, r1_b1, r1_b2, r1_b3) = transpose4x4(
                    _mm_add_epi32(st[4], i4),
                    _mm_add_epi32(st[5], i5),
                    _mm_add_epi32(st[6], i6),
                    _mm_add_epi32(st[7], i7),
                );

                let (r2_b0, r2_b1, r2_b2, r2_b3) = transpose4x4(
                    _mm_add_epi32(st[8], i8),
                    _mm_add_epi32(st[9], i9),
                    _mm_add_epi32(st[10], i10),
                    _mm_add_epi32(st[11], i11),
                );

                let (r3_b0, r3_b1, r3_b2, r3_b3) = transpose4x4(
                    _mm_add_epi32(st[12], i12),
                    _mm_add_epi32(st[13], i13),
                    _mm_add_epi32(st[14], i14),
                    _mm_add_epi32(st[15], i15),
                );

                let [
                    o0,
                    o1,
                    o2,
                    o3,
                    o4,
                    o5,
                    o6,
                    o7,
                    o8,
                    o9,
                    o10,
                    o11,
                    o12,
                    o13,
                    o14,
                    o15,
                ] = quad.as_chunks_mut::<16>().0
                else {
                    continue;
                };

                *o0 = store128_le(r0_b0);
                *o1 = store128_le(r1_b0);
                *o2 = store128_le(r2_b0);
                *o3 = store128_le(r3_b0);
                *o4 = store128_le(r0_b1);
                *o5 = store128_le(r1_b1);
                *o6 = store128_le(r2_b1);
                *o7 = store128_le(r3_b1);
                *o8 = store128_le(r0_b2);
                *o9 = store128_le(r1_b2);
                *o10 = store128_le(r2_b2);
                *o11 = store128_le(r3_b2);
                *o12 = store128_le(r0_b3);
                *o13 = store128_le(r1_b3);
                *o14 = store128_le(r2_b3);
                *o15 = store128_le(r3_b3);
            }
        }

        let (blocks, _) = rem.as_chunks_mut::<64>();
        if !blocks.is_empty() {
            let c0 = _mm_set_epi32(0x6b20_6574, 0x7962_2d32, 0x3320_646e, 0x6170_7865);
            let rk1 = _mm_set_epi32(
                k3.cast_signed(),
                k2.cast_signed(),
                k1.cast_signed(),
                k0.cast_signed(),
            );

            let rk2 = _mm_set_epi32(
                k7.cast_signed(),
                k6.cast_signed(),
                k5.cast_signed(),
                k4.cast_signed(),
            );

            for block in blocks {
                let ctr = counter;
                counter = counter.wrapping_add(1);
                let i3 = _mm_set_epi32(
                    s_hi,
                    s_lo,
                    ((ctr >> 32) as u32).cast_signed(),
                    (ctr as u32).cast_signed(),
                );

                let (mut r0, mut r1, mut r2, mut r3) = (c0, rk1, rk2, i3);
                for _ in 0..4 {
                    r0 = _mm_add_epi32(r0, r1);
                    r3 = rotl16(_mm_xor_si128(r3, r0));
                    r2 = _mm_add_epi32(r2, r3);
                    r1 = rotl12(_mm_xor_si128(r1, r2));
                    r0 = _mm_add_epi32(r0, r1);
                    r3 = rotl8(_mm_xor_si128(r3, r0));
                    r2 = _mm_add_epi32(r2, r3);
                    r1 = rotl7(_mm_xor_si128(r1, r2));

                    r1 = _mm_shuffle_epi32::<0x39>(r1);
                    r2 = _mm_shuffle_epi32::<0x4e>(r2);
                    r3 = _mm_shuffle_epi32::<0x93>(r3);

                    r0 = _mm_add_epi32(r0, r1);
                    r3 = rotl16(_mm_xor_si128(r3, r0));
                    r2 = _mm_add_epi32(r2, r3);
                    r1 = rotl12(_mm_xor_si128(r1, r2));
                    r0 = _mm_add_epi32(r0, r1);
                    r3 = rotl8(_mm_xor_si128(r3, r0));
                    r2 = _mm_add_epi32(r2, r3);
                    r1 = rotl7(_mm_xor_si128(r1, r2));

                    r1 = _mm_shuffle_epi32::<0x93>(r1);
                    r2 = _mm_shuffle_epi32::<0x4e>(r2);
                    r3 = _mm_shuffle_epi32::<0x39>(r3);
                }

                let [o0, o1, o2, o3] = block.as_chunks_mut::<16>().0 else {
                    continue;
                };

                *o0 = store128_le(_mm_add_epi32(r0, c0));
                *o1 = store128_le(_mm_add_epi32(r1, rk1));
                *o2 = store128_le(_mm_add_epi32(r2, rk2));
                *o3 = store128_le(_mm_add_epi32(r3, i3));
            }
        }

        counter
    }

    #[inline]
    pub(super) fn fill_blocks(key: &[u32; 8], counter: u64, stream: u64, dest: &mut [u8]) -> u64 {
        // SAFETY: Baseline `x86_64` ABI (`x86-64-v1`) guarantees SSE2 availability.
        #[allow(unsafe_code)]
        unsafe {
            fill_blocks_sse2(key, counter, stream, dest)
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod imp {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vaddq_u64, vdupq_n_u32, vdupq_n_u64, veorq_u32, vextq_u32,
        vgetq_lane_u64, vreinterpretq_u16_u32, vreinterpretq_u32_u16, vreinterpretq_u32_u64,
        vreinterpretq_u64_u32, vrev32q_u16, vsetq_lane_u32, vsetq_lane_u64, vshlq_n_u32,
        vsriq_n_u32, vzip1q_u32, vzip1q_u64, vzip2q_u32, vzip2q_u64,
    };

    #[target_feature(enable = "neon")]
    #[inline]
    fn make4(a: u32, b: u32, c: u32, d: u32) -> uint32x4_t {
        vsetq_lane_u32::<3>(
            d,
            vsetq_lane_u32::<2>(c, vsetq_lane_u32::<1>(b, vdupq_n_u32(a))),
        )
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rotl16(v: uint32x4_t) -> uint32x4_t {
        vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)))
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rotl12(v: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<20>(vshlq_n_u32::<12>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rotl8(v: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<24>(vshlq_n_u32::<8>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rotl7(v: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<25>(vshlq_n_u32::<7>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn qr(
        mut a: uint32x4_t,
        mut b: uint32x4_t,
        mut c: uint32x4_t,
        mut d: uint32x4_t,
    ) -> (uint32x4_t, uint32x4_t, uint32x4_t, uint32x4_t) {
        a = vaddq_u32(a, b);
        d = rotl16(veorq_u32(d, a));
        c = vaddq_u32(c, d);
        b = rotl12(veorq_u32(b, c));
        a = vaddq_u32(a, b);
        d = rotl8(veorq_u32(d, a));
        c = vaddq_u32(c, d);
        b = rotl7(veorq_u32(b, c));
        (a, b, c, d)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn double_round4(
        mut s0: uint32x4_t,
        mut s1: uint32x4_t,
        mut s2: uint32x4_t,
        mut s3: uint32x4_t,
        mut s4: uint32x4_t,
        mut s5: uint32x4_t,
        mut s6: uint32x4_t,
        mut s7: uint32x4_t,
        mut s8: uint32x4_t,
        mut s9: uint32x4_t,
        mut s10: uint32x4_t,
        mut s11: uint32x4_t,
        mut s12: uint32x4_t,
        mut s13: uint32x4_t,
        mut s14: uint32x4_t,
        mut s15: uint32x4_t,
    ) -> [uint32x4_t; 16] {
        (s0, s4, s8, s12) = qr(s0, s4, s8, s12);
        (s1, s5, s9, s13) = qr(s1, s5, s9, s13);
        (s2, s6, s10, s14) = qr(s2, s6, s10, s14);
        (s3, s7, s11, s15) = qr(s3, s7, s11, s15);
        (s0, s5, s10, s15) = qr(s0, s5, s10, s15);
        (s1, s6, s11, s12) = qr(s1, s6, s11, s12);
        (s2, s7, s8, s13) = qr(s2, s7, s8, s13);
        (s3, s4, s9, s14) = qr(s3, s4, s9, s14);
        [
            s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
        ]
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn transpose4x4(
        w0: uint32x4_t,
        w1: uint32x4_t,
        w2: uint32x4_t,
        w3: uint32x4_t,
    ) -> (uint32x4_t, uint32x4_t, uint32x4_t, uint32x4_t) {
        let t0 = vreinterpretq_u64_u32(vzip1q_u32(w0, w1));
        let t1 = vreinterpretq_u64_u32(vzip1q_u32(w2, w3));
        let t2 = vreinterpretq_u64_u32(vzip2q_u32(w0, w1));
        let t3 = vreinterpretq_u64_u32(vzip2q_u32(w2, w3));

        (
            vreinterpretq_u32_u64(vzip1q_u64(t0, t1)),
            vreinterpretq_u32_u64(vzip2q_u64(t0, t1)),
            vreinterpretq_u32_u64(vzip1q_u64(t2, t3)),
            vreinterpretq_u32_u64(vzip2q_u64(t2, t3)),
        )
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn store128_le(v: uint32x4_t) -> [u8; 16] {
        let v64 = vreinterpretq_u64_u32(v);
        let lo = vgetq_lane_u64::<0>(v64).to_le_bytes();
        let hi = vgetq_lane_u64::<1>(v64).to_le_bytes();

        [
            lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3],
            hi[4], hi[5], hi[6], hi[7],
        ]
    }

    #[target_feature(enable = "neon")]
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    fn fill_blocks_neon(key: &[u32; 8], mut counter: u64, stream: u64, dest: &mut [u8]) -> u64 {
        let s_lo = stream as u32;
        let s_hi = (stream >> 32) as u32;
        let [k0, k1, k2, k3, k4, k5, k6, k7] = *key;

        let (quads, rem) = dest.as_chunks_mut::<256>();
        if !quads.is_empty() {
            let i0 = vdupq_n_u32(0x6170_7865);
            let i1 = vdupq_n_u32(0x3320_646e);
            let i2 = vdupq_n_u32(0x7962_2d32);
            let i3 = vdupq_n_u32(0x6b20_6574);
            let i4 = vdupq_n_u32(k0);
            let i5 = vdupq_n_u32(k1);
            let i6 = vdupq_n_u32(k2);
            let i7 = vdupq_n_u32(k3);
            let i8 = vdupq_n_u32(k4);
            let i9 = vdupq_n_u32(k5);
            let i10 = vdupq_n_u32(k6);
            let i11 = vdupq_n_u32(k7);
            let i14 = vdupq_n_u32(s_lo);
            let i15 = vdupq_n_u32(s_hi);
            let step4 = vdupq_n_u64(4);

            let mut ctr01 = vsetq_lane_u64::<1>(counter.wrapping_add(1), vdupq_n_u64(counter));
            let mut ctr23 = vsetq_lane_u64::<1>(
                counter.wrapping_add(3),
                vdupq_n_u64(counter.wrapping_add(2)),
            );

            for quad in quads {
                let c01_32 = vreinterpretq_u32_u64(ctr01);
                let c23_32 = vreinterpretq_u32_u64(ctr23);
                let lo02 = vzip1q_u32(c01_32, c23_32);
                let hi13 = vzip2q_u32(c01_32, c23_32);
                let i12 = vzip1q_u32(lo02, hi13);
                let i13 = vzip2q_u32(lo02, hi13);

                ctr01 = vaddq_u64(ctr01, step4);
                ctr23 = vaddq_u64(ctr23, step4);
                counter = counter.wrapping_add(4);

                let mut st = [
                    i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15,
                ];

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                st = double_round4(
                    st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10],
                    st[11], st[12], st[13], st[14], st[15],
                );

                let (r0_b0, r0_b1, r0_b2, r0_b3) = transpose4x4(
                    vaddq_u32(st[0], i0),
                    vaddq_u32(st[1], i1),
                    vaddq_u32(st[2], i2),
                    vaddq_u32(st[3], i3),
                );

                let (r1_b0, r1_b1, r1_b2, r1_b3) = transpose4x4(
                    vaddq_u32(st[4], i4),
                    vaddq_u32(st[5], i5),
                    vaddq_u32(st[6], i6),
                    vaddq_u32(st[7], i7),
                );

                let (r2_b0, r2_b1, r2_b2, r2_b3) = transpose4x4(
                    vaddq_u32(st[8], i8),
                    vaddq_u32(st[9], i9),
                    vaddq_u32(st[10], i10),
                    vaddq_u32(st[11], i11),
                );

                let (r3_b0, r3_b1, r3_b2, r3_b3) = transpose4x4(
                    vaddq_u32(st[12], i12),
                    vaddq_u32(st[13], i13),
                    vaddq_u32(st[14], i14),
                    vaddq_u32(st[15], i15),
                );

                let [
                    o0,
                    o1,
                    o2,
                    o3,
                    o4,
                    o5,
                    o6,
                    o7,
                    o8,
                    o9,
                    o10,
                    o11,
                    o12,
                    o13,
                    o14,
                    o15,
                ] = quad.as_chunks_mut::<16>().0
                else {
                    continue;
                };

                *o0 = store128_le(r0_b0);
                *o1 = store128_le(r1_b0);
                *o2 = store128_le(r2_b0);
                *o3 = store128_le(r3_b0);
                *o4 = store128_le(r0_b1);
                *o5 = store128_le(r1_b1);
                *o6 = store128_le(r2_b1);
                *o7 = store128_le(r3_b1);
                *o8 = store128_le(r0_b2);
                *o9 = store128_le(r1_b2);
                *o10 = store128_le(r2_b2);
                *o11 = store128_le(r3_b2);
                *o12 = store128_le(r0_b3);
                *o13 = store128_le(r1_b3);
                *o14 = store128_le(r2_b3);
                *o15 = store128_le(r3_b3);
            }
        }

        let (blocks, _) = rem.as_chunks_mut::<64>();
        if !blocks.is_empty() {
            let c0 = make4(0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574);
            let rk1 = make4(k0, k1, k2, k3);
            let rk2 = make4(k4, k5, k6, k7);

            for block in blocks {
                let ctr = counter;
                counter = counter.wrapping_add(1);
                let i3 = make4(ctr as u32, (ctr >> 32) as u32, s_lo, s_hi);
                let (mut r0, mut r1, mut r2, mut r3) = (c0, rk1, rk2, i3);

                for _ in 0..4 {
                    r0 = vaddq_u32(r0, r1);
                    r3 = rotl16(veorq_u32(r3, r0));
                    r2 = vaddq_u32(r2, r3);
                    r1 = rotl12(veorq_u32(r1, r2));
                    r0 = vaddq_u32(r0, r1);
                    r3 = rotl8(veorq_u32(r3, r0));
                    r2 = vaddq_u32(r2, r3);
                    r1 = rotl7(veorq_u32(r1, r2));

                    r1 = vextq_u32::<1>(r1, r1);
                    r2 = vextq_u32::<2>(r2, r2);
                    r3 = vextq_u32::<3>(r3, r3);

                    r0 = vaddq_u32(r0, r1);
                    r3 = rotl16(veorq_u32(r3, r0));
                    r2 = vaddq_u32(r2, r3);
                    r1 = rotl12(veorq_u32(r1, r2));
                    r0 = vaddq_u32(r0, r1);
                    r3 = rotl8(veorq_u32(r3, r0));
                    r2 = vaddq_u32(r2, r3);
                    r1 = rotl7(veorq_u32(r1, r2));

                    r1 = vextq_u32::<3>(r1, r1);
                    r2 = vextq_u32::<2>(r2, r2);
                    r3 = vextq_u32::<1>(r3, r3);
                }

                let [o0, o1, o2, o3] = block.as_chunks_mut::<16>().0 else {
                    continue;
                };

                *o0 = store128_le(vaddq_u32(r0, c0));
                *o1 = store128_le(vaddq_u32(r1, rk1));
                *o2 = store128_le(vaddq_u32(r2, rk2));
                *o3 = store128_le(vaddq_u32(r3, i3));
            }
        }

        counter
    }

    #[inline]
    pub(super) fn fill_blocks(key: &[u32; 8], counter: u64, stream: u64, dest: &mut [u8]) -> u64 {
        // SAFETY: Baseline `aarch64` Linux ABI guarantees NEON (AdvSIMD) availability.
        #[allow(unsafe_code)]
        unsafe {
            fill_blocks_neon(key, counter, stream, dest)
        }
    }
}

#[inline]
pub(super) fn fill_full_blocks(key: &[u32; 8], counter: u64, stream: u64, dest: &mut [u8]) -> u64 {
    imp::fill_blocks(key, counter, stream, dest)
}
