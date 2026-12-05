use rcore_sys::CpuFeatures;
#[cfg(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
use rcore_sys::invariant;

/// Reflected Castagnoli CRC-32C polynomial (`x^32 + x^28 + ... + 1`).
const POLY: u32 = 0x82F6_3B78;

/// Slicing-by-8 lookup tables generated at compile time.
const TABLES: [[u32; 256]; 8] = build_tables();

#[allow(clippy::indexing_slicing)]
const fn build_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let mut crc = i as u32;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }

    let mut t = 1usize;
    while t < 8 {
        let mut idx = 0usize;
        while idx < 256 {
            let prev = tables[t - 1][idx];
            tables[t][idx] = tables[0][(prev & 0xFF) as usize] ^ (prev >> 8);
            idx += 1;
        }
        t += 1;
    }
    tables
}

/// Computes the CRC-32C (Castagnoli) checksum of `data`.
#[must_use]
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Appends `data` to an existing CRC-32C checksum using the best available CPU ISA.
#[must_use]
#[inline]
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    crc32c_with_features(crc, data, CpuFeatures::cached())
}

/// Appends `data` to an existing CRC-32C checksum using an explicit [`CpuFeatures`] mask.
#[must_use]
#[inline]
pub fn crc32c_with_features(crc: u32, data: &[u8], features: CpuFeatures) -> u32 {
    if data.is_empty() {
        return crc;
    }
    // Intersect with detected hardware capabilities so safe callers can never forge unsupported ISAs.
    let features = features.intersection(CpuFeatures::cached());

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_sse42() {
        // SAFETY: Caller / `CpuFeatures` confirmed `SSE4.2` is supported on this CPU.
        #[allow(unsafe_code)]
        return unsafe { __rcore_isa_sse42_crc32c(crc, data) };
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.has_arm_crc32() {
        // SAFETY: Caller / `CpuFeatures` confirmed ARMv8 `CRC32` is supported on this CPU.
        #[allow(unsafe_code)]
        return unsafe { __rcore_isa_arm_crc32c(crc, data) };
    }

    let _ = features;
    crc32c_slicing8(crc, data)
}

/// Portable slicing-by-8 CRC-32C kernel (zero `unsafe`).
#[must_use]
fn crc32c_slicing8(crc: u32, data: &[u8]) -> u32 {
    let mut state = !crc;
    let (chunks, rem) = data.as_chunks::<8>();

    for &[b0, b1, b2, b3, b4, b5, b6, b7] in chunks {
        let lo = u32::from_le_bytes([b0, b1, b2, b3]) ^ state;
        let hi = u32::from_le_bytes([b4, b5, b6, b7]);

        let t7 = TABLES[7].get((lo & 0xFF) as usize).copied().unwrap_or(0);
        let t6 = TABLES[6]
            .get(((lo >> 8) & 0xFF) as usize)
            .copied()
            .unwrap_or(0);
        let t5 = TABLES[5]
            .get(((lo >> 16) & 0xFF) as usize)
            .copied()
            .unwrap_or(0);
        let t4 = TABLES[4].get((lo >> 24) as usize).copied().unwrap_or(0);
        let t3 = TABLES[3].get((hi & 0xFF) as usize).copied().unwrap_or(0);
        let t2 = TABLES[2]
            .get(((hi >> 8) & 0xFF) as usize)
            .copied()
            .unwrap_or(0);
        let t1 = TABLES[1]
            .get(((hi >> 16) & 0xFF) as usize)
            .copied()
            .unwrap_or(0);
        let t0 = TABLES[0].get((hi >> 24) as usize).copied().unwrap_or(0);
        state = t7 ^ t6 ^ t5 ^ t4 ^ t3 ^ t2 ^ t1 ^ t0;
    }

    for &byte in rem {
        let idx = ((state ^ u32::from(byte)) & 0xFF) as usize;
        let entry = TABLES[0].get(idx).copied().unwrap_or(0);
        state = entry ^ (state >> 8);
    }

    !state
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn gf2_matrix_times(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn gf2_matrix_square(mat: &[u32; 32]) -> [u32; 32] {
    let mut out = [0u32; 32];
    let mut n = 0usize;
    while n < 32 {
        out[n] = gf2_matrix_times(mat, mat[n]);
        n += 1;
    }
    out
}

/// Precomputed GF(2) shift operator for `len` zero bytes.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[allow(clippy::indexing_slicing)]
const fn build_shift_matrix(mut len: usize) -> [u32; 32] {
    let mut odd = [0u32; 32];
    odd[0] = POLY;
    let mut row = 1u32;
    let mut n = 1usize;
    while n < 32 {
        odd[n] = row;
        row <<= 1;
        n += 1;
    }

    let mut even = gf2_matrix_square(&odd);
    odd = gf2_matrix_square(&even);

    // Identity matrix
    let mut acc = [0u32; 32];
    let mut k = 0usize;
    while k < 32 {
        acc[k] = 1u32 << k;
        k += 1;
    }

    loop {
        even = gf2_matrix_square(&odd);
        if (len & 1) != 0 {
            let mut next = [0u32; 32];
            let mut j = 0usize;
            while j < 32 {
                next[j] = gf2_matrix_times(&even, acc[j]);
                j += 1;
            }
            acc = next;
        }
        len >>= 1;
        if len == 0 {
            break;
        }

        odd = gf2_matrix_square(&even);
        if (len & 1) != 0 {
            let mut next = [0u32; 32];
            let mut j = 0usize;
            while j < 32 {
                next[j] = gf2_matrix_times(&odd, acc[j]);
                j += 1;
            }
            acc = next;
        }
        len >>= 1;
        if len == 0 {
            break;
        }
    }

    acc
}

/// Combines `crc1 = crc32c(a)` and `crc2 = crc32c(b)` into `crc32c(a || b)` where `len2 = b.len()`.
#[must_use]
#[allow(clippy::indexing_slicing)]
pub const fn crc32c_combine(mut crc1: u32, crc2: u32, mut len2: usize) -> u32 {
    if len2 == 0 {
        return crc1;
    }

    let mut odd = [0u32; 32];
    odd[0] = POLY;
    let mut row = 1u32;
    let mut n = 1usize;
    while n < 32 {
        odd[n] = row;
        row <<= 1;
        n += 1;
    }

    let mut even = gf2_matrix_square(&odd);
    odd = gf2_matrix_square(&even);

    loop {
        even = gf2_matrix_square(&odd);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }

        odd = gf2_matrix_square(&even);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }

    crc1 ^ crc2
}

/// Precomputed 4x256 byte-wise GF(2) shift tables for fast 4096-byte lane recombination.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[allow(clippy::indexing_slicing)]
const fn build_shift_byte_table(len: usize) -> [[u32; 256]; 4] {
    let mat = build_shift_matrix(len);
    let mut tbl = [[0u32; 256]; 4];
    let mut byte_idx = 0usize;
    while byte_idx < 4 {
        let mut val = 0u32;
        while val < 256 {
            tbl[byte_idx][val as usize] = gf2_matrix_times(&mat, val << (byte_idx * 8));
            val += 1;
        }
        byte_idx += 1;
    }
    tbl
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
const SHIFT_4096_TBL: [[u32; 256]; 4] = build_shift_byte_table(4096);

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[inline]
fn shift_4096(v: u32) -> u32 {
    let t0 = SHIFT_4096_TBL[0]
        .get((v & 0xFF) as usize)
        .copied()
        .unwrap_or(0);
    let t1 = SHIFT_4096_TBL[1]
        .get(((v >> 8) & 0xFF) as usize)
        .copied()
        .unwrap_or(0);
    let t2 = SHIFT_4096_TBL[2]
        .get(((v >> 16) & 0xFF) as usize)
        .copied()
        .unwrap_or(0);
    let t3 = SHIFT_4096_TBL[3]
        .get((v >> 24) as usize)
        .copied()
        .unwrap_or(0);
    t0 ^ t1 ^ t2 ^ t3
}

/// Hardware SSE4.2 CRC-32C kernel (3-way interleaved 4096-byte blocks + 8B/1B tail).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_sse42_crc32c(init: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    const LANE_BYTES: usize = 4096;
    const BLOCK_BYTES: usize = LANE_BYTES * 3;

    let mut ptr = data.as_ptr();
    let mut rem = data.len();
    let mut crc = u64::from(!init);

    // 3-way parallel `crc32q` hides the 3-cycle latency of hardware CRC32 on x86_64.
    while rem >= BLOCK_BYTES {
        let mut c0 = crc;
        let mut c1 = 0u64;
        let mut c2 = 0u64;

        let mut i = 0usize;
        while i < LANE_BYTES {
            // SAFETY: `i < 4096` and `rem >= 12288`.
            let p0 = unsafe { ptr.add(i) };
            // SAFETY: `p0` has 8 readable bytes.
            let w0 = unsafe { p0.cast::<u64>().read_unaligned() };
            // SAFETY: `i + 4096 < 8192` and `rem >= 12288`.
            let p1 = unsafe { ptr.add(i + LANE_BYTES) };
            // SAFETY: `p1` has 8 readable bytes.
            let w1 = unsafe { p1.cast::<u64>().read_unaligned() };
            // SAFETY: `i + 8192 < 12288` and `rem >= 12288`.
            let p2 = unsafe { ptr.add(i + LANE_BYTES * 2) };
            // SAFETY: `p2` has 8 readable bytes.
            let w2 = unsafe { p2.cast::<u64>().read_unaligned() };

            c0 = _mm_crc32_u64(c0, w0);
            c1 = _mm_crc32_u64(c1, w1);
            c2 = _mm_crc32_u64(c2, w2);
            i += 8;
        }

        #[allow(clippy::cast_possible_truncation)]
        let combined01 = shift_4096(c0 as u32) ^ (c1 as u32);
        #[allow(clippy::cast_possible_truncation)]
        let merged = shift_4096(combined01) ^ (c2 as u32);
        crc = u64::from(merged);

        // SAFETY: `rem >= BLOCK_BYTES`.
        ptr = unsafe { ptr.add(BLOCK_BYTES) };
        rem -= BLOCK_BYTES;
    }

    while rem >= 8 {
        // SAFETY: `rem >= 8`.
        let word = unsafe { ptr.cast::<u64>().read_unaligned() };
        crc = _mm_crc32_u64(crc, word);
        // SAFETY: `rem >= 8`.
        ptr = unsafe { ptr.add(8) };
        rem -= 8;
    }

    #[allow(clippy::cast_possible_truncation)]
    let mut crc32 = crc as u32;
    while rem > 0 {
        // SAFETY: `rem > 0`.
        let byte = unsafe { ptr.read() };
        crc32 = _mm_crc32_u8(crc32, byte);
        // SAFETY: `rem > 0`.
        ptr = unsafe { ptr.add(1) };
        rem -= 1;
    }

    invariant!(rem == 0);
    !crc32
}

/// Hardware `ARMv8` CRC32C kernel.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "crc")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_arm_crc32c(init: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut ptr = data.as_ptr();
    let mut rem = data.len();
    let mut crc = !init;

    while rem >= 8 {
        // SAFETY: `rem >= 8`.
        let word = unsafe { ptr.cast::<u64>().read_unaligned() };
        crc = __crc32cd(crc, word);
        // SAFETY: `rem >= 8`.
        ptr = unsafe { ptr.add(8) };
        rem -= 8;
    }
    if rem >= 4 {
        // SAFETY: `rem >= 4`.
        let word = unsafe { ptr.cast::<u32>().read_unaligned() };
        crc = __crc32cw(crc, word);
        // SAFETY: `rem >= 4`.
        ptr = unsafe { ptr.add(4) };
        rem -= 4;
    }
    if rem >= 2 {
        // SAFETY: `rem >= 2`.
        let half = unsafe { ptr.cast::<u16>().read_unaligned() };
        crc = __crc32ch(crc, half);
        // SAFETY: `rem >= 2`.
        ptr = unsafe { ptr.add(2) };
        rem -= 2;
    }
    if rem == 1 {
        // SAFETY: `rem == 1`.
        let byte = unsafe { ptr.read() };
        crc = __crc32cb(crc, byte);
        rem = 0;
    }

    invariant!(rem == 0);
    !crc
}

/// Streaming CRC-32C (Castagnoli) hasher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Crc32c {
    state: u32,
}

impl Crc32c {
    /// Creates a new CRC-32C hasher initialized to `0`.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    /// Creates a CRC-32C hasher starting from a previous checksum `init`.
    #[must_use]
    #[inline]
    pub const fn with_init(init: u32) -> Self {
        Self { state: init }
    }

    /// Feeds `data` into the running checksum.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state = crc32c_append(self.state, data);
    }

    /// Combines another chunk's checksum (`other_crc`, length `other_len`) into `self`.
    #[inline]
    pub const fn combine(&mut self, other_crc: u32, other_len: usize) {
        self.state = crc32c_combine(self.state, other_crc, other_len);
    }

    /// Returns the current CRC-32C value.
    #[must_use]
    #[inline]
    pub const fn finalize(self) -> u32 {
        self.state
    }
}
