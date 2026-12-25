use core::fmt;

use carbyne_sys::{OsError, ProcessArgs};

use super::rng::chacha_block;

/// 256-bit explicit root seed for deterministic PRNGs and simulation runs.
///
/// Formats as lowercase hexadecimal in [`fmt::Debug`] so failing simulation seeds can be
/// logged and replayed verbatim.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Seed([u8; 32]);

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const fn hex_nibble(n: u8) -> u8 {
            if n < 10 { b'0' + n } else { b'a' + (n - 10) }
        }

        f.write_str("Seed(")?;
        for &b in &self.0 {
            let buf = [hex_nibble(b >> 4), hex_nibble(b & 0x0f)];
            if let Ok(s) = core::str::from_utf8(&buf) {
                f.write_str(s)?;
            }
        }

        f.write_str(")")
    }
}

impl Seed {
    /// Wraps 32 raw seed bytes directly.
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Expands a 64-bit seed (such as a CLI/CI simulation seed) into 32 well-distributed bytes
    /// via `SplitMix64`, ensuring full avalanche even for `Seed::from_u64(0)`.
    #[must_use]
    #[inline]
    pub const fn from_u64(seed: u64) -> Self {
        let mut state = seed;
        let w0 = splitmix64_next(&mut state).to_le_bytes();
        let w1 = splitmix64_next(&mut state).to_le_bytes();
        let w2 = splitmix64_next(&mut state).to_le_bytes();
        let w3 = splitmix64_next(&mut state).to_le_bytes();

        Self([
            w0[0], w0[1], w0[2], w0[3], w0[4], w0[5], w0[6], w0[7], w1[0], w1[1], w1[2], w1[3],
            w1[4], w1[5], w1[6], w1[7], w2[0], w2[1], w2[2], w2[3], w2[4], w2[5], w2[6], w2[7],
            w3[0], w3[1], w3[2], w3[3], w3[4], w3[5], w3[6], w3[7],
        ])
    }

    /// Bootstraps a cryptographic root seed from the operating system via `getrandom(2)`.
    ///
    /// Call this only at the explicit process edge; pass derived `Seed`s or `Rng`s inward. For
    /// keys and other secrets use [`SecureRng::from_os`](super::SecureRng::from_os), because a
    /// `Seed` can be copied and prints its bytes.
    pub fn from_os() -> Result<Self, OsError> {
        let mut bytes = [0u8; 32];
        carbyne_sys::os::entropy::fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Bootstraps a seed from the kernel's 16-byte `AT_RANDOM` auxiliary vector entry without
    /// issuing a syscall, expanding it through `ChaCha8` to 32 bytes.
    #[must_use]
    pub fn from_aux_random(args: ProcessArgs) -> Option<Self> {
        let &[
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ] = args.startup_random()?;

        let w0 = u32::from_le_bytes([b0, b1, b2, b3]);
        let w1 = u32::from_le_bytes([b4, b5, b6, b7]);
        let w2 = u32::from_le_bytes([b8, b9, b10, b11]);
        let w3 = u32::from_le_bytes([b12, b13, b14, b15]);

        let key = [
            w0,
            w1,
            w2,
            w3,
            w0 ^ 0x9e37_79b9,
            w1 ^ 0x9e37_79b9,
            w2 ^ 0x9e37_79b9,
            w3 ^ 0x9e37_79b9,
        ];

        let block = chacha_block::<4>(&key, 0, 0x5243_4f52_455f_4155);
        let mut out = [0u8; 32];
        out.copy_from_slice(&block[..32]);
        Some(Self(out))
    }

    /// Deterministically derives an independent child `Seed` for a subsystem, virtual node,
    /// or swarm iteration using `ChaCha8` domain separation.
    #[must_use]
    pub fn derive(self, domain: &[u8], index: u64) -> Self {
        let key = self.to_u32_words();
        // Mix `domain` into a 64-bit stream ID using FNV-1a + length separation.
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ (domain.len() as u64);
        for &b in domain {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }

        let block = chacha_block::<4>(&key, index, h);
        let mut out = [0u8; 32];
        out.copy_from_slice(&block[..32]);
        Self(out)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Scrubs all 32 seed bytes with volatile zeros via `carbyne_sys::mem::zeroize_bytes`.
    #[inline]
    pub fn zeroize(&mut self) {
        carbyne_sys::mem::zeroize_bytes(&mut self.0);
    }

    #[must_use]
    #[inline]
    pub(crate) const fn to_u32_words(self) -> [u32; 8] {
        let b = self.0;
        [
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
        ]
    }

    #[must_use]
    #[inline]
    pub(crate) const fn to_u64_words(self) -> [u64; 4] {
        let b = self.0;
        [
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        ]
    }
}

#[inline]
pub(super) const fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
