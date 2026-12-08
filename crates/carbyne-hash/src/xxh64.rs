//! Official Yann Collet `XXH64` (xxHash64) non-cryptographic hash (used by Zstandard RFC 8878).

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
const fn round64(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(PRIME64_1)
}

#[inline]
const fn merge_round64(mut acc: u64, val: u64) -> u64 {
    let v = round64(0, val);
    acc ^= v;
    acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

#[inline]
const fn avalanche64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(PRIME64_3);
    h ^= h >> 32;
    h
}

/// Streaming `XXH64` hasher.
#[derive(Debug, Clone)]
pub struct Xxh64 {
    seed: u64,
    total_len: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    buf: [u8; 32],
    buf_len: usize,
}

impl Xxh64 {
    #[must_use]
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self {
            seed,
            total_len: 0,
            v1: seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2),
            v2: seed.wrapping_add(PRIME64_2),
            v3: seed,
            v4: seed.wrapping_sub(PRIME64_1),
            buf: [0; 32],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);

        if self.buf_len > 0 {
            let need = 32 - self.buf_len;
            if input.len() < need {
                if let Some(dst) = self.buf.get_mut(self.buf_len..self.buf_len + input.len()) {
                    dst.copy_from_slice(input);
                }

                self.buf_len += input.len();
                return;
            }

            let (head, rest) = input.split_at(need);
            if let Some(dst) = self.buf.get_mut(self.buf_len..32) {
                dst.copy_from_slice(head);
            }

            self.process_stripe(&self.buf.clone());
            self.buf_len = 0;
            input = rest;
        }

        let (stripes, rem) = input.as_chunks::<32>();
        for stripe in stripes {
            self.process_stripe(stripe);
        }

        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }

            self.buf_len = rem.len();
        }
    }

    #[inline]
    const fn process_stripe(&mut self, s: &[u8; 32]) {
        self.v1 = round64(
            self.v1,
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        );

        self.v2 = round64(
            self.v2,
            u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
        );

        self.v3 = round64(
            self.v3,
            u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]),
        );

        self.v4 = round64(
            self.v4,
            u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]),
        );
    }

    #[must_use]
    pub fn finish(&self) -> u64 {
        let mut h = if self.total_len >= 32 {
            let mut acc = self
                .v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18));
            acc = merge_round64(acc, self.v1);
            acc = merge_round64(acc, self.v2);
            acc = merge_round64(acc, self.v3);
            merge_round64(acc, self.v4)
        } else {
            self.seed.wrapping_add(PRIME64_5)
        };

        h = h.wrapping_add(self.total_len);
        finalize_tail64(h, self.buf.get(..self.buf_len).unwrap_or(&[]))
    }
}

#[inline]
fn finalize_tail64(mut h: u64, mut rem: &[u8]) -> u64 {
    let (eights, tail) = rem.as_chunks::<8>();
    for &[b0, b1, b2, b3, b4, b5, b6, b7] in eights {
        let k1 = round64(0, u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]));
        h ^= k1;
        h = h
            .rotate_left(27)
            .wrapping_mul(PRIME64_1)
            .wrapping_add(PRIME64_4);
    }

    rem = tail;
    if let Some((head, tail)) = rem.split_at_checked(4) {
        if let [b0, b1, b2, b3] = *head {
            let lane = u64::from(u32::from_le_bytes([b0, b1, b2, b3]));
            h ^= lane.wrapping_mul(PRIME64_1);
            h = h
                .rotate_left(23)
                .wrapping_mul(PRIME64_2)
                .wrapping_add(PRIME64_3);
        }

        rem = tail;
    }

    for &b in rem {
        h ^= u64::from(b).wrapping_mul(PRIME64_5);
        h = h.rotate_left(11).wrapping_mul(PRIME64_1);
    }

    avalanche64(h)
}

/// One-shot `XXH64` hash.
#[must_use]
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    let mut h = if input.len() >= 32 {
        let mut v1 = seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2);
        let mut v2 = seed.wrapping_add(PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME64_1);

        let (stripes, rem) = input.as_chunks::<32>();
        for a in stripes {
            v1 = round64(
                v1,
                u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]),
            );

            v2 = round64(
                v2,
                u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]),
            );

            v3 = round64(
                v3,
                u64::from_le_bytes([a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]]),
            );

            v4 = round64(
                v4,
                u64::from_le_bytes([a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]]),
            );
        }

        let mut acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        acc = merge_round64(acc, v1);
        acc = merge_round64(acc, v2);
        acc = merge_round64(acc, v3);
        acc = merge_round64(acc, v4).wrapping_add(input.len() as u64);
        return finalize_tail64(acc, rem);
    } else {
        seed.wrapping_add(PRIME64_5)
    };

    h = h.wrapping_add(input.len() as u64);
    finalize_tail64(h, input)
}
