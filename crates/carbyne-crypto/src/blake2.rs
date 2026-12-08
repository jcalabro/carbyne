//! RFC 7693 `BLAKE2b` cryptographic hash (variable digest length `1..=64`, optional key `0..=64`).
//!
//! Used internally by RFC 9106 Argon2id and exposed directly for general-purpose hashing.
//! 100% `#![forbid(unsafe_code)]`.

use crate::secret::Zeroize;
use crate::subtle::{Choice, ct_eq};

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Streaming RFC 7693 `BLAKE2b` hasher.
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    t: [u64; 2],
    buf: [u8; 128],
    buf_len: usize,
    out_len: usize,
}

impl core::fmt::Debug for Blake2b {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Blake2b")
            .field("out_len", &self.out_len)
            .finish_non_exhaustive()
    }
}

impl Zeroize for Blake2b {
    #[inline]
    fn zeroize(&mut self) {
        self.h.zeroize();
        self.t.zeroize();
        self.buf.zeroize();
        self.buf_len.zeroize();
        self.out_len.zeroize();
    }
}

impl Drop for Blake2b {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Blake2b {
    pub const BLOCK_LEN: usize = 128;
    pub const MAX_OUT_LEN: usize = 64;
    pub const MAX_KEY_LEN: usize = 64;

    /// Creates an unkeyed `BLAKE2b` hasher producing `out_len` bytes (`1..=64`).
    #[must_use]
    pub fn new(out_len: usize) -> Option<Self> {
        Self::new_keyed(&[], out_len)
    }

    /// Creates a `BLAKE2b` hasher with optional `key` (`0..=64` bytes) and `out_len` (`1..=64`).
    #[must_use]
    pub fn new_keyed(key: &[u8], out_len: usize) -> Option<Self> {
        if out_len == 0 || out_len > Self::MAX_OUT_LEN || key.len() > Self::MAX_KEY_LEN {
            return None;
        }

        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ (out_len as u64);
        let mut state = Self {
            h,
            t: [0, 0],
            buf: [0u8; 128],
            buf_len: 0,
            out_len,
        };

        if !key.is_empty() {
            if let Some(dst) = state.buf.get_mut(..key.len()) {
                dst.copy_from_slice(key);
            }

            state.buf_len = 128;
        }

        Some(state)
    }

    /// Feeds `data` into the `BLAKE2b` state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        if self.buf_len == 128 {
            self.add_counter(128);
            compress(&mut self.h, &self.buf, self.t, false);
            self.buf.zeroize();
            self.buf_len = 0;
        }

        if self.buf_len > 0 {
            let need = 128 - self.buf_len;
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }

            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if !data.is_empty() && self.buf_len == 128 {
                self.add_counter(128);
                compress(&mut self.h, &self.buf, self.t, false);
                self.buf.zeroize();
                self.buf_len = 0;
            }
        }

        // Keep the final non-empty block buffered so `finalize` sets the finalization flag `f0`.
        while data.len() > 128 {
            if let Some((block_slice, rest)) = data.split_first_chunk::<128>() {
                self.add_counter(128);
                compress(&mut self.h, block_slice, self.t, false);
                data = rest;
            } else {
                break;
            }
        }

        if !data.is_empty() {
            if let Some(dst) = self.buf.get_mut(..data.len()) {
                dst.copy_from_slice(data);
            }

            self.buf_len = data.len();
        }
    }

    /// Finalizes the hash into `out` (must have `out.len() == out_len`).
    pub fn finalize_into(mut self, out: &mut [u8]) {
        carbyne_sys::invariant_eq!(out.len(), self.out_len);
        self.add_counter(self.buf_len as u64);
        if let Some(tail) = self.buf.get_mut(self.buf_len..) {
            tail.fill(0);
        }

        compress(&mut self.h, &self.buf, self.t, true);

        let mut full = [0u8; 64];
        let (chunks, _) = full.as_chunks_mut::<8>();
        for (chunk, &w) in chunks.iter_mut().zip(self.h.iter()) {
            *chunk = w.to_le_bytes();
        }

        if let Some(src) = full.get(..self.out_len) {
            out.copy_from_slice(src);
        }

        full.zeroize();
    }

    /// Finalizes a 32-byte BLAKE2b-256 digest.
    #[must_use]
    pub fn finalize_32(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.finalize_into(&mut out);
        out
    }

    /// Finalizes a 64-byte BLAKE2b-512 digest.
    #[must_use]
    pub fn finalize_64(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.finalize_into(&mut out);
        out
    }

    #[inline]
    const fn add_counter(&mut self, inc: u64) {
        let (lo, carry) = self.t[0].overflowing_add(inc);
        self.t[0] = lo;
        self.t[1] = self.t[1].wrapping_add(carry as u64);
    }
}

/// Computes unkeyed BLAKE2b-256 of `data` in one shot.
#[must_use]
#[inline]
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2b {
        h: {
            let mut iv = IV;
            iv[0] ^= 0x0101_0020;
            iv
        },
        t: [0, 0],
        buf: [0u8; 128],
        buf_len: 0,
        out_len: 32,
    };

    h.update(data);
    h.finalize_32()
}

/// Computes unkeyed BLAKE2b-512 of `data` in one shot.
#[must_use]
#[inline]
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut h = Blake2b {
        h: {
            let mut iv = IV;
            iv[0] ^= 0x0101_0040;
            iv
        },
        t: [0, 0],
        buf: [0u8; 128],
        buf_len: 0,
        out_len: 64,
    };

    h.update(data);
    h.finalize_64()
}

/// Computes unkeyed `BLAKE2b` of `data` into `out` (`out.len()` must be in `1..=64`).
///
/// Aborts via `invariant!` if `out.is_empty()` or `out.len() > 64`; use [`try_blake2b_var`] for
/// fallible untrusted output lengths.
pub fn blake2b_var(data: &[u8], out: &mut [u8]) {
    carbyne_sys::invariant!(!out.is_empty() && out.len() <= Blake2b::MAX_OUT_LEN);
    if let Some(mut h) = Blake2b::new(out.len()) {
        h.update(data);
        h.finalize_into(out);
    }
}

/// Fallibly computes unkeyed `BLAKE2b` of `data` into `out`, returning `None` if `out.len()` is
/// outside `1..=64`.
#[must_use]
pub fn try_blake2b_var(data: &[u8], out: &mut [u8]) -> Option<()> {
    let mut h = Blake2b::new(out.len())?;
    h.update(data);
    h.finalize_into(out);
    Some(())
}

/// Fallibly computes keyed `BLAKE2b` MAC of `data` into `out` (`key.len()` in `1..=64`,
/// `out.len()` in `1..=64`). Returns `None` if `key` is empty (use [`try_blake2b_var`] for unkeyed).
#[must_use]
pub fn blake2b_keyed(key: &[u8], data: &[u8], out: &mut [u8]) -> Option<()> {
    if key.is_empty() {
        return None;
    }

    let mut h = Blake2b::new_keyed(key, out.len())?;
    h.update(data);
    h.finalize_into(out);
    Some(())
}

/// Verifies a keyed `BLAKE2b` MAC (`expected_tag.len()` in `1..=64`, `key.len()` in `1..=64`) in
/// constant time, volatile-zeroizing the computed tag.
pub fn blake2b_verify_keyed(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Choice {
    if key.is_empty() || expected_tag.is_empty() || expected_tag.len() > Blake2b::MAX_OUT_LEN {
        return Choice::FALSE;
    }

    let Some(mut h) = Blake2b::new_keyed(key, expected_tag.len()) else {
        return Choice::FALSE;
    };

    h.update(data);
    let mut actual_buf = [0u8; Blake2b::MAX_OUT_LEN];
    let Some(actual) = actual_buf.get_mut(..expected_tag.len()) else {
        return Choice::FALSE;
    };

    h.finalize_into(actual);
    let ok = ct_eq(actual, expected_tag);
    actual_buf.zeroize();
    ok
}

/// Verifies a keyed `BLAKE2b` MAC in constant time, returning `Result<(), MacError>`.
pub fn blake2b_verify_mac(
    key: &[u8],
    data: &[u8],
    expected_tag: &[u8],
) -> Result<(), crate::hmac::MacError> {
    if blake2b_verify_keyed(key, data, expected_tag).to_bool() {
        Ok(())
    } else {
        Err(crate::hmac::MacError)
    }
}

#[allow(clippy::indexing_slicing)]
fn compress(h: &mut [u64; 8], block: &[u8; 128], t: [u64; 2], last: bool) {
    let mut m = [0u64; 16];
    let (chunks, _) = block.as_chunks::<8>();
    for (slot, &chunk) in m.iter_mut().zip(chunks.iter()) {
        *slot = u64::from_le_bytes(chunk);
    }

    let mut v = [
        h[0],
        h[1],
        h[2],
        h[3],
        h[4],
        h[5],
        h[6],
        h[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        IV[4] ^ t[0],
        IV[5] ^ t[1],
        if last { !IV[6] } else { IV[6] },
        IV[7],
    ];

    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(32);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(24);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(63);
        };
    }

    for s in &SIGMA {
        g!(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g!(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g!(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g!(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g!(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g!(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g!(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g!(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }

    m.zeroize();
    v.zeroize();
}
