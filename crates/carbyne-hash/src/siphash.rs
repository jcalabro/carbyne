use core::hash::{BuildHasher, Hasher};

use carbyne_sys::invariant;

const INIT_V0: u64 = 0x736f_6d65_7073_6575;
const INIT_V1: u64 = 0x646f_7261_6e64_6f6d;
const INIT_V2: u64 = 0x6c79_6765_6e65_7261;
const INIT_V3: u64 = 0x7465_6462_7974_6573;

#[inline]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[derive(Debug, Clone, Copy)]
struct SipCore<const C_ROUNDS: usize, const D_ROUNDS: usize> {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
    tail_len: usize,
    total_len: usize,
}

impl<const C_ROUNDS: usize, const D_ROUNDS: usize> SipCore<C_ROUNDS, D_ROUNDS> {
    #[inline]
    const fn new(k0: u64, k1: u64) -> Self {
        Self {
            v0: INIT_V0 ^ k0,
            v1: INIT_V1 ^ k1,
            v2: INIT_V2 ^ k0,
            v3: INIT_V3 ^ k1,
            tail: 0,
            tail_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    const fn compress(&mut self, msg: u64) {
        self.v3 ^= msg;
        let mut i = 0;
        while i < C_ROUNDS {
            sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
            i += 1;
        }

        self.v0 ^= msg;
    }

    #[inline]
    fn write(&mut self, mut data: &[u8]) {
        invariant!(self.tail_len < 8);
        self.total_len = self.total_len.wrapping_add(data.len());

        if self.tail_len > 0 {
            let need = 8 - self.tail_len;
            if data.len() < need {
                for &b in data {
                    self.tail |= u64::from(b) << (self.tail_len * 8);
                    self.tail_len += 1;
                }

                invariant!(self.tail_len < 8);
                return;
            }

            if let Some((head, rest)) = data.split_at_checked(need) {
                for &b in head {
                    self.tail |= u64::from(b) << (self.tail_len * 8);
                    self.tail_len += 1;
                }

                let word = self.tail;
                self.tail = 0;
                self.tail_len = 0;
                self.compress(word);
                data = rest;
            }
        }

        let (chunks, rem) = data.as_chunks::<8>();
        for &chunk in chunks {
            self.compress(u64::from_le_bytes(chunk));
        }

        for &b in rem {
            self.tail |= u64::from(b) << (self.tail_len * 8);
            self.tail_len += 1;
        }

        invariant!(self.tail_len < 8);
    }

    #[inline]
    const fn finish(&self) -> u64 {
        let b = ((self.total_len as u64) & 0xFF) << 56 | self.tail;
        let mut v0 = self.v0;
        let mut v1 = self.v1;
        let mut v2 = self.v2;
        let mut v3 = self.v3;

        v3 ^= b;
        let mut c = 0;
        while c < C_ROUNDS {
            sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
            c += 1;
        }

        v0 ^= b;

        v2 ^= 0xFF;
        let mut d = 0;
        while d < D_ROUNDS {
            sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
            d += 1;
        }

        v0 ^ v1 ^ v2 ^ v3
    }
}

/// Computes one-shot keyed SipHash-1-3 over `data`.
#[must_use]
#[inline]
pub fn siphash13(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut h = SipHasher13::new_with_keys(k0, k1);
    h.write(data);
    h.finish()
}

/// Computes one-shot keyed SipHash-2-4 over `data`.
#[must_use]
#[inline]
pub fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut h = SipHasher24::new_with_keys(k0, k1);
    h.write(data);
    h.finish()
}

/// Streaming SipHash-1-3 hasher (`HashDoS`-safe keyed hash for `FixedTable`).
#[derive(Debug, Clone, Copy)]
pub struct SipHasher13 {
    core: SipCore<1, 3>,
}

impl SipHasher13 {
    /// Creates a SipHash-1-3 hasher seeded with explicit 128-bit key `(k0, k1)`.
    #[must_use]
    #[inline]
    pub const fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            core: SipCore::new(k0, k1),
        }
    }
}

impl Hasher for SipHasher13 {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.core.write(bytes);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.core.finish()
    }
}

/// Streaming SipHash-2-4 hasher (`HashDoS`-safe keyed hash for `FixedTable`).
#[derive(Debug, Clone, Copy)]
pub struct SipHasher24 {
    core: SipCore<2, 4>,
}

impl SipHasher24 {
    /// Creates a SipHash-2-4 hasher seeded with explicit 128-bit key `(k0, k1)`.
    #[must_use]
    #[inline]
    pub const fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            core: SipCore::new(k0, k1),
        }
    }
}

impl Hasher for SipHasher24 {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.core.write(bytes);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.core.finish()
    }
}

/// Explicit-key [`BuildHasher`] producing [`SipHasher13`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SipBuildHasher13 {
    k0: u64,
    k1: u64,
}

impl SipBuildHasher13 {
    #[must_use]
    #[inline]
    pub const fn new(k0: u64, k1: u64) -> Self {
        Self { k0, k1 }
    }
}

impl BuildHasher for SipBuildHasher13 {
    type Hasher = SipHasher13;

    #[inline]
    fn build_hasher(&self) -> SipHasher13 {
        SipHasher13::new_with_keys(self.k0, self.k1)
    }
}

/// Explicit-key [`BuildHasher`] producing [`SipHasher24`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SipBuildHasher24 {
    k0: u64,
    k1: u64,
}

impl SipBuildHasher24 {
    #[must_use]
    #[inline]
    pub const fn new(k0: u64, k1: u64) -> Self {
        Self { k0, k1 }
    }
}

impl BuildHasher for SipBuildHasher24 {
    type Hasher = SipHasher24;

    #[inline]
    fn build_hasher(&self) -> SipHasher24 {
        SipHasher24::new_with_keys(self.k0, self.k1)
    }
}
