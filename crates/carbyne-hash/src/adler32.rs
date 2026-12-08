//! Official RFC 1950 Adler-32 checksum (used by Zlib).
//!
//! Defers modulo `65521` reduction every `5552` bytes (`NMAX`) for multi-GB/s pure safe Rust speed.

const MOD_ADLER: u32 = 65_521;
// Largest number of bytes before `b` can overflow `u32` (`255 * n*(n+1)/2 + (n+1)*65520 <= u32::MAX`).
const NMAX: usize = 5_552;

/// Streaming RFC 1950 Adler-32 checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Adler32 {
    a: u32,
    b: u32,
}

impl Default for Adler32 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Adler32 {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self { a: 1, b: 0 }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        let mut a = self.a;
        let mut b = self.b;

        while !data.is_empty() {
            let chunk_len = data.len().min(NMAX);
            let (chunk, rest) = data.split_at(chunk_len);
            data = rest;

            let (blocks, rem) = chunk.as_chunks::<8>();
            for &[b0, b1, b2, b3, b4, b5, b6, b7] in blocks {
                a += u32::from(b0);
                b += a;
                a += u32::from(b1);
                b += a;
                a += u32::from(b2);
                b += a;
                a += u32::from(b3);
                b += a;
                a += u32::from(b4);
                b += a;
                a += u32::from(b5);
                b += a;
                a += u32::from(b6);
                b += a;
                a += u32::from(b7);
                b += a;
            }

            for &byte in rem {
                a += u32::from(byte);
                b += a;
            }

            a %= MOD_ADLER;
            b %= MOD_ADLER;
        }

        self.a = a;
        self.b = b;
    }

    #[must_use]
    #[inline]
    pub const fn finish(self) -> u32 {
        (self.b << 16) | self.a
    }
}

/// One-shot RFC 1950 Adler-32 checksum.
#[must_use]
#[inline]
pub fn adler32(data: &[u8]) -> u32 {
    let mut h = Adler32::new();
    h.update(data);
    h.finish()
}
