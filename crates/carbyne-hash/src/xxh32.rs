//! Official Yann Collet `XXH32` (xxHash32) non-cryptographic hash (used by LZ4 Frame).

const PRIME32_1: u32 = 0x9E37_79B1;
const PRIME32_2: u32 = 0x85EB_CA77;
const PRIME32_3: u32 = 0xC2B2_AE3D;
const PRIME32_4: u32 = 0x27D4_EB2F;
const PRIME32_5: u32 = 0x1656_67B1;

#[inline]
const fn round32(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(PRIME32_2))
        .rotate_left(13)
        .wrapping_mul(PRIME32_1)
}

#[inline]
const fn avalanche32(mut h: u32) -> u32 {
    h ^= h >> 15;
    h = h.wrapping_mul(PRIME32_2);
    h ^= h >> 13;
    h = h.wrapping_mul(PRIME32_3);
    h ^= h >> 16;
    h
}

/// Streaming `XXH32` hasher.
#[derive(Debug, Clone)]
pub struct Xxh32 {
    seed: u32,
    total_len: u64,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    buf: [u8; 16],
    buf_len: usize,
}

impl Xxh32 {
    #[must_use]
    #[inline]
    pub const fn new(seed: u32) -> Self {
        Self {
            seed,
            total_len: 0,
            v1: seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2),
            v2: seed.wrapping_add(PRIME32_2),
            v3: seed,
            v4: seed.wrapping_sub(PRIME32_1),
            buf: [0; 16],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);

        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            if input.len() < need {
                if let Some(dst) = self.buf.get_mut(self.buf_len..self.buf_len + input.len()) {
                    dst.copy_from_slice(input);
                }

                self.buf_len += input.len();
                return;
            }

            let (head, rest) = input.split_at(need);
            if let Some(dst) = self.buf.get_mut(self.buf_len..16) {
                dst.copy_from_slice(head);
            }

            self.process_stripe(&self.buf.clone());
            self.buf_len = 0;
            input = rest;
        }

        let (stripes, rem) = input.as_chunks::<16>();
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
    const fn process_stripe(&mut self, s: &[u8; 16]) {
        self.v1 = round32(self.v1, u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
        self.v2 = round32(self.v2, u32::from_le_bytes([s[4], s[5], s[6], s[7]]));
        self.v3 = round32(self.v3, u32::from_le_bytes([s[8], s[9], s[10], s[11]]));
        self.v4 = round32(self.v4, u32::from_le_bytes([s[12], s[13], s[14], s[15]]));
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn finish(&self) -> u32 {
        let mut h = if self.total_len >= 16 {
            self.v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18))
        } else {
            self.seed.wrapping_add(PRIME32_5)
        };

        h = h.wrapping_add(self.total_len as u32);
        finalize_tail(h, self.buf.get(..self.buf_len).unwrap_or(&[]))
    }
}

#[inline]
fn finalize_tail(mut h: u32, rem: &[u8]) -> u32 {
    let (quads, tail) = rem.as_chunks::<4>();
    for &[b0, b1, b2, b3] in quads {
        let lane = u32::from_le_bytes([b0, b1, b2, b3]);
        h = h
            .wrapping_add(lane.wrapping_mul(PRIME32_3))
            .rotate_left(17)
            .wrapping_mul(PRIME32_4);
    }

    for &b in tail {
        h = h
            .wrapping_add(u32::from(b).wrapping_mul(PRIME32_5))
            .rotate_left(11)
            .wrapping_mul(PRIME32_1);
    }

    avalanche32(h)
}

/// One-shot `XXH32` hash.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    let mut h = if input.len() >= 16 {
        let mut v1 = seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2);
        let mut v2 = seed.wrapping_add(PRIME32_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME32_1);

        let (stripes, rem) = input.as_chunks::<16>();
        for a in stripes {
            v1 = round32(v1, u32::from_le_bytes([a[0], a[1], a[2], a[3]]));
            v2 = round32(v2, u32::from_le_bytes([a[4], a[5], a[6], a[7]]));
            v3 = round32(v3, u32::from_le_bytes([a[8], a[9], a[10], a[11]]));
            v4 = round32(v4, u32::from_le_bytes([a[12], a[13], a[14], a[15]]));
        }

        let acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
            .wrapping_add(input.len() as u32);
        return finalize_tail(acc, rem);
    } else {
        seed.wrapping_add(PRIME32_5)
    };

    h = h.wrapping_add(input.len() as u32);
    finalize_tail(h, input)
}
