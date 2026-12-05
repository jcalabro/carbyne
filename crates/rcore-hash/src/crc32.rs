use rcore_sys::CpuFeatures;
#[cfg(all(not(miri), target_arch = "aarch64"))]
use rcore_sys::invariant;

/// Reflected IEEE 802.3 CRC-32 polynomial (used by gzip, zlib, Ethernet, PNG).
const POLY: u32 = 0xEDB8_8320;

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

/// Computes the IEEE CRC-32 checksum of `data`.
#[must_use]
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    crc32_append(0, data)
}

/// Appends `data` to an existing IEEE CRC-32 checksum using the best available CPU ISA.
#[must_use]
#[inline]
pub fn crc32_append(crc: u32, data: &[u8]) -> u32 {
    crc32_with_features(crc, data, CpuFeatures::cached())
}

/// Appends `data` to an existing IEEE CRC-32 checksum using an explicit [`CpuFeatures`] mask.
#[must_use]
#[inline]
pub fn crc32_with_features(crc: u32, data: &[u8], features: CpuFeatures) -> u32 {
    if data.is_empty() {
        return crc;
    }
    let features = features.intersection(CpuFeatures::cached());

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.has_arm_crc32() {
        // SAFETY: Caller / `CpuFeatures` confirmed ARMv8 `CRC32` is supported on this CPU.
        #[allow(unsafe_code)]
        return unsafe { __rcore_isa_arm_crc32(crc, data) };
    }

    let _ = features;
    crc32_slicing8(crc, data)
}

#[must_use]
fn crc32_slicing8(crc: u32, data: &[u8]) -> u32 {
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

/// Combines `crc1 = crc32(a)` and `crc2 = crc32(b)` into `crc32(a || b)` where `len2 = b.len()`.
#[must_use]
#[allow(clippy::indexing_slicing)]
pub const fn crc32_combine(mut crc1: u32, crc2: u32, mut len2: usize) -> u32 {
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

/// Hardware `ARMv8` IEEE CRC32 kernel.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "crc")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_arm_crc32(init: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};

    let mut ptr = data.as_ptr();
    let mut rem = data.len();
    let mut crc = !init;

    while rem >= 8 {
        // SAFETY: `rem >= 8`.
        let word = unsafe { ptr.cast::<u64>().read_unaligned() };
        crc = __crc32d(crc, word);
        // SAFETY: `rem >= 8`.
        ptr = unsafe { ptr.add(8) };
        rem -= 8;
    }
    if rem >= 4 {
        // SAFETY: `rem >= 4`.
        let word = unsafe { ptr.cast::<u32>().read_unaligned() };
        crc = __crc32w(crc, word);
        // SAFETY: `rem >= 4`.
        ptr = unsafe { ptr.add(4) };
        rem -= 4;
    }
    if rem >= 2 {
        // SAFETY: `rem >= 2`.
        let half = unsafe { ptr.cast::<u16>().read_unaligned() };
        crc = __crc32h(crc, half);
        // SAFETY: `rem >= 2`.
        ptr = unsafe { ptr.add(2) };
        rem -= 2;
    }
    if rem == 1 {
        // SAFETY: `rem == 1`.
        let byte = unsafe { ptr.read() };
        crc = __crc32b(crc, byte);
        rem = 0;
    }

    invariant!(rem == 0);
    !crc
}

/// Streaming IEEE CRC-32 hasher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Crc32 {
    state: u32,
}

impl Crc32 {
    /// Creates a new IEEE CRC-32 hasher initialized to `0`.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    /// Creates a CRC-32 hasher starting from a previous checksum `init`.
    #[must_use]
    #[inline]
    pub const fn with_init(init: u32) -> Self {
        Self { state: init }
    }

    /// Feeds `data` into the running checksum.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state = crc32_append(self.state, data);
    }

    /// Combines another chunk's checksum (`other_crc`, length `other_len`) into `self`.
    #[inline]
    pub const fn combine(&mut self, other_crc: u32, other_len: usize) {
        self.state = crc32_combine(self.state, other_crc, other_len);
    }

    /// Returns the current IEEE CRC-32 value.
    #[must_use]
    #[inline]
    pub const fn finalize(self) -> u32 {
        self.state
    }
}
