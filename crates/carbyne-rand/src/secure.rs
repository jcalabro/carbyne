use core::fmt;

use carbyne_sys::OsError;
use carbyne_sys::mem::{zeroize_bytes, zeroize_primitives};

use super::rng::{RngCore, chacha_block};
use super::seed::Seed;

/// Unpredictable generator for keys, nonces, tokens, and protocol identifiers.
///
/// Every call runs `ChaCha20` under the current key. The first 32 bytes replace that key and the
/// caller gets the bytes after them, so reading this state later does not reveal earlier output.
///
/// It is not `Clone`, because two copies would hand out the same bytes. Use [`Self::fork`] to
/// give a task or connection a generator of its own.
pub struct SecureRng {
    key: [u32; 8],
}

impl fmt::Debug for SecureRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureRng").finish_non_exhaustive()
    }
}

impl Drop for SecureRng {
    fn drop(&mut self) {
        zeroize_primitives(&mut self.key);
    }
}

impl SecureRng {
    /// Keys a generator from the operating system. Production code should start here.
    ///
    /// Do not replace an error with a fixed seed: every key drawn afterwards would be public.
    pub fn from_os() -> Result<Self, OsError> {
        let mut bytes = [0u8; 32];
        carbyne_sys::os::entropy::fill(&mut bytes)?;
        let mut rng = Self { key: [0; 8] };
        rng.set_key(&bytes);
        zeroize_bytes(&mut bytes);
        Ok(rng)
    }

    /// Keys a generator from `seed`, for simulation and tests that must replay.
    ///
    /// Anyone who knows or can guess `seed` can compute every output. There is no `from_u64`
    /// because 64 bits are few enough to search.
    #[must_use]
    pub const fn from_seed(seed: Seed) -> Self {
        Self {
            key: seed.to_u32_words(),
        }
    }

    /// Fills `dest` with unpredictable bytes and replaces the key.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut first = chacha_block::<10>(&self.key, 0, 0);
        let (next_key, spare) = first.split_at(32);
        let (head, tail) = dest.split_at_mut(dest.len().min(spare.len()));
        for (dst, src) in head.iter_mut().zip(spare) {
            *dst = *src;
        }

        for (chunk, counter) in tail.chunks_mut(64).zip(1u64..) {
            let mut block = chacha_block::<10>(&self.key, counter, 0);
            for (dst, src) in chunk.iter_mut().zip(&block) {
                *dst = *src;
            }

            zeroize_bytes(&mut block);
        }

        self.set_key(next_key);
        zeroize_bytes(&mut first);
    }

    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    #[must_use]
    pub fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    /// Draws a fresh key for an unrelated generator.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        let mut bytes = [0u8; 32];
        self.fill_bytes(&mut bytes);
        let mut child = Self { key: [0; 8] };
        child.set_key(&bytes);
        zeroize_bytes(&mut bytes);
        child
    }

    fn set_key(&mut self, bytes: &[u8]) {
        for (word, raw) in self.key.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*raw);
        }
    }
}

impl RngCore for SecureRng {
    fn next_u64(&mut self) -> u64 {
        Self::next_u64(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        Self::fill_bytes(self, dest);
    }
}
