//! RFC 9106 Argon2id (plus Argon2d and Argon2i) memory-hard password hashing and KDF.
//!
//! Zero hidden heap allocations: callers supply explicit working memory either as a typed
//! `&mut [Argon2Block]` buffer or carved transiently from an [`rcore_alloc::Scratch`].
//! All working memory is deterministically wiped with volatile zeros before returning.
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use rcore_alloc::{AllocError, Scratch};

use crate::blake2::Blake2b;
use crate::secret::Zeroize;
use crate::subtle::{Choice, ct_eq};

/// Argon2 specification version (`0x13` = v1.3, RFC 9106).
pub const ARGON2_VERSION: u32 = 0x13;

/// Number of synchronization slices per pass (RFC 9106 §3.1).
const SYNC_POINTS: u32 = 4;

/// A single 1024-byte Argon2 memory block (`128 * u64`), cache-line aligned.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Argon2Block(pub [u64; 128]);

impl Default for Argon2Block {
    #[inline]
    fn default() -> Self {
        Self([0u64; 128])
    }
}

impl fmt::Debug for Argon2Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Argon2Block([REDACTED])")
    }
}

impl Zeroize for Argon2Block {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Argon2 variant selector. Prefer [`Argon2Variant::Argon2id`] (RFC 9106 default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u32)]
pub enum Argon2Variant {
    /// Data-dependent indexing (maximum GPU resistance; vulnerable to side channels).
    Argon2d = 0,
    /// Data-independent indexing (side-channel resistant).
    Argon2i = 1,
    /// Hybrid (recommended default per RFC 9106 §4): side-channel resistant first half-pass,
    /// data-dependent thereafter.
    #[default]
    Argon2id = 2,
}

/// Validated Argon2 parameters (RFC 9106 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Argon2Params {
    /// Variant (`Argon2id` recommended).
    pub variant: Argon2Variant,
    /// Memory cost in KiB (1 KiB = one [`Argon2Block`]; minimum `8 * lanes`).
    pub m_cost_kib: u32,
    /// Number of passes / iterations (`>= 1`).
    pub t_cost: u32,
    /// Degree of parallelism / lanes (`1..=2^24 - 1`).
    pub lanes: u32,
    /// Desired output tag length in bytes (`>= 4`).
    pub tag_len: u32,
}

impl Argon2Params {
    /// RFC 9106 §4 second recommended option for memory-constrained environments:
    /// 64 MiB, 3 iterations, 4 lanes, 32-byte tag.
    pub const RECOMMENDED: Self = Self {
        variant: Argon2Variant::Argon2id,
        m_cost_kib: 65_536,
        t_cost: 3,
        lanes: 4,
        tag_len: 32,
    };

    /// OWASP interactive minimum (19 MiB, 2 iterations, 1 lane, 32-byte tag).
    pub const INTERACTIVE: Self = Self {
        variant: Argon2Variant::Argon2id,
        m_cost_kib: 19_456,
        t_cost: 2,
        lanes: 1,
        tag_len: 32,
    };

    /// RFC 9106 §4 high-security option (256 MiB, 1 iteration, 4 lanes, 32-byte tag).
    pub const HIGH_MEMORY: Self = Self {
        variant: Argon2Variant::Argon2id,
        m_cost_kib: 262_144,
        t_cost: 1,
        lanes: 4,
        tag_len: 32,
    };

    /// Creates custom Argon2id parameters, returning `Err` if any RFC 9106 bound is violated.
    pub const fn new(
        variant: Argon2Variant,
        m_cost_kib: u32,
        t_cost: u32,
        lanes: u32,
        tag_len: u32,
    ) -> Result<Self, Argon2Error> {
        let p = Self {
            variant,
            m_cost_kib,
            t_cost,
            lanes,
            tag_len,
        };
        match p.validate() {
            Ok(()) => Ok(p),
            Err(e) => Err(e),
        }
    }

    /// Validates all RFC 9106 parameter constraints.
    pub const fn validate(&self) -> Result<(), Argon2Error> {
        if self.lanes == 0 || self.lanes >= (1 << 24) {
            return Err(Argon2Error::InvalidLanes);
        }
        if self.t_cost == 0 {
            return Err(Argon2Error::InvalidTimeCost);
        }
        if self.tag_len < 4 {
            return Err(Argon2Error::InvalidTagLen);
        }
        let Some(min_mem) = self.lanes.checked_mul(8) else {
            return Err(Argon2Error::InvalidMemoryCost);
        };
        if self.m_cost_kib < min_mem {
            return Err(Argon2Error::InvalidMemoryCost);
        }
        Ok(())
    }

    /// Exact number of 1024-byte [`Argon2Block`]s required (`m' = 4 * p * floor(m / (4 * p))`).
    #[must_use]
    pub const fn required_blocks(&self) -> usize {
        if self.lanes == 0 {
            return 0;
        }
        let unit = self.lanes * SYNC_POINTS;
        if unit == 0 {
            return 0;
        }
        ((self.m_cost_kib / unit) * unit) as usize
    }
}

/// Error returned by Argon2 parameter validation or execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Argon2Error {
    InvalidLanes,
    InvalidTimeCost,
    InvalidMemoryCost,
    InvalidTagLen,
    SaltTooShort,
    OutputLenMismatch,
    WorkspaceTooSmall,
    Alloc(AllocError),
}

impl fmt::Display for Argon2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidLanes => "Argon2 lanes must be in 1..2^24",
            Self::InvalidTimeCost => "Argon2 time cost must be >= 1",
            Self::InvalidMemoryCost => "Argon2 memory cost must be >= 8 * lanes KiB",
            Self::InvalidTagLen => "Argon2 tag length must be >= 4 bytes",
            Self::SaltTooShort => "Argon2 salt must be >= 8 bytes",
            Self::OutputLenMismatch => "Argon2 output slice length does not match params.tag_len",
            Self::WorkspaceTooSmall => "Argon2 caller workspace has fewer blocks than required",
            Self::Alloc(_) => "Argon2 scratch allocation failed",
        };
        f.write_str(msg)
    }
}

/// Computes Argon2 (`Argon2id` recommended) using an explicit caller-supplied `&mut [Argon2Block]`
/// working buffer (`workspace.len() >= params.required_blocks()`).
///
/// The used portion of `workspace` is volatile-zeroized before returning.
#[allow(clippy::too_many_lines)]
pub fn argon2_with_workspace(
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    associated_data: &[u8],
    workspace: &mut [Argon2Block],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    if salt.len() < 8 {
        return Err(Argon2Error::SaltTooShort);
    }
    if out.len() != params.tag_len as usize {
        return Err(Argon2Error::OutputLenMismatch);
    }

    let m_prime = params.required_blocks();
    let Some(mem) = workspace.get_mut(..m_prime) else {
        return Err(Argon2Error::WorkspaceTooSmall);
    };

    let lanes = params.lanes as usize;
    let lane_len = m_prime / lanes;
    let seg_len = lane_len / (SYNC_POINTS as usize);

    // Step 1: H0 = BLAKE2b-64(p || T || m || t || v || y || len(P) || P || len(S) || S || len(K) || K || len(X) || X).
    let mut h0 = compute_h0(&params, password, salt, secret, associated_data);

    // Step 2: Fill initial two blocks B[i][0] and B[i][1] per lane via H'.
    let mut h0_ext = [0u8; 72];
    h0_ext[..64].copy_from_slice(&h0);
    let mut raw_block = [0u8; 1024];

    for lane in 0..lanes {
        #[allow(clippy::cast_possible_truncation)]
        let lane_u32 = lane as u32;
        h0_ext[68..72].copy_from_slice(&lane_u32.to_le_bytes());

        h0_ext[64..68].copy_from_slice(&0u32.to_le_bytes());
        blake2b_long(&h0_ext, &mut raw_block);
        if let Some(slot) = mem.get_mut(lane * lane_len) {
            bytes_to_block(&raw_block, slot);
        }

        h0_ext[64..68].copy_from_slice(&1u32.to_le_bytes());
        blake2b_long(&h0_ext, &mut raw_block);
        if let Some(slot) = mem.get_mut(lane * lane_len + 1) {
            bytes_to_block(&raw_block, slot);
        }
    }
    h0.zeroize();
    h0_ext.zeroize();
    raw_block.zeroize();

    // Step 3: Fill segments across passes and synchronization slices.
    let mut addr_input = Argon2Block::default();
    let mut addr_block = Argon2Block::default();
    let mut zero_block = Argon2Block::default();
    let mut tmp_block = Argon2Block::default();

    for pass in 0..params.t_cost {
        for slice in 0..SYNC_POINTS {
            let data_independent = match params.variant {
                Argon2Variant::Argon2d => false,
                Argon2Variant::Argon2i => true,
                Argon2Variant::Argon2id => pass == 0 && slice < 2,
            };

            for lane in 0..lanes {
                let start_idx = if pass == 0 && slice == 0 {
                    2usize
                } else {
                    0usize
                };
                let mut addr_counter = 0u64;

                if data_independent {
                    addr_input.0.fill(0);
                    addr_input.0[0] = u64::from(pass);
                    addr_input.0[1] = lane as u64;
                    addr_input.0[2] = u64::from(slice);
                    addr_input.0[3] = m_prime as u64;
                    addr_input.0[4] = u64::from(params.t_cost);
                    addr_input.0[5] = u64::from(params.variant as u32);
                }

                for index in start_idx..seg_len {
                    let cur_col = (slice as usize) * seg_len + index;
                    let prev_col = if cur_col == 0 {
                        lane_len - 1
                    } else {
                        cur_col - 1
                    };

                    let (j1, j2) = if data_independent {
                        if index % 128 == 0 || (index == start_idx && addr_counter == 0) {
                            addr_counter += 1;
                            addr_input.0[6] = addr_counter;
                            compress_g(&zero_block, &addr_input, &mut tmp_block);
                            compress_g(&zero_block, &tmp_block, &mut addr_block);
                        }
                        let val = addr_block.0.get(index % 128).copied().unwrap_or(0);
                        #[allow(clippy::cast_possible_truncation)]
                        (val as u32, (val >> 32) as u32)
                    } else {
                        let prev_word = mem.get(lane * lane_len + prev_col).map_or(0, |b| b.0[0]);
                        #[allow(clippy::cast_possible_truncation)]
                        (prev_word as u32, (prev_word >> 32) as u32)
                    };

                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (j2 as usize) % lanes
                    };

                    let ref_col =
                        index_alpha(pass, slice, index, lane_len, seg_len, ref_lane == lane, j1);

                    let prev_block = mem
                        .get(lane * lane_len + prev_col)
                        .copied()
                        .unwrap_or_default();
                    let ref_block = mem
                        .get(ref_lane * lane_len + ref_col)
                        .copied()
                        .unwrap_or_default();
                    compress_g(&prev_block, &ref_block, &mut tmp_block);

                    if let Some(dst) = mem.get_mut(lane * lane_len + cur_col) {
                        if pass == 0 {
                            *dst = tmp_block;
                        } else {
                            for (d, &s) in dst.0.iter_mut().zip(tmp_block.0.iter()) {
                                *d ^= s;
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 4: Final block C = XOR of last column across all lanes, then tag = H'(C, tag_len).
    let mut final_block = Argon2Block::default();
    for lane in 0..lanes {
        if let Some(last) = mem.get(lane * lane_len + (lane_len - 1)) {
            for (d, &s) in final_block.0.iter_mut().zip(last.0.iter()) {
                *d ^= s;
            }
        }
    }
    let mut final_bytes = [0u8; 1024];
    block_to_bytes(&final_block, &mut final_bytes);
    blake2b_long(&final_bytes, out);

    // Scrub all working state with volatile writes.
    final_bytes.zeroize();
    final_block.zeroize();
    addr_input.zeroize();
    addr_block.zeroize();
    zero_block.zeroize();
    tmp_block.zeroize();
    for blk in mem.iter_mut() {
        blk.zeroize();
    }

    Ok(())
}

/// Computes Argon2id using working memory carved from an [`rcore_alloc::Scratch`].
///
/// The scratch scope is deterministically zeroized before returning.
pub fn argon2id_in(
    scratch: &mut Scratch<'_>,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    let n_blocks = params.required_blocks();
    let mut scope = scratch.scope();
    let workspace = scope
        .alloc_copied(n_blocks, Argon2Block::default())
        .map_err(Argon2Error::Alloc)?;
    argon2_with_workspace(params, password, salt, &[], &[], workspace, out)
}

/// Verifies a password against an expected Argon2id hash in constant time.
pub fn argon2id_verify_in(
    scratch: &mut Scratch<'_>,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    expected_tag: &[u8],
) -> Result<Choice, Argon2Error> {
    if expected_tag.len() > 128 {
        return Err(Argon2Error::InvalidTagLen);
    }
    let mut computed = [0u8; 128];
    let Some(dst) = computed.get_mut(..expected_tag.len()) else {
        return Err(Argon2Error::InvalidTagLen);
    };
    argon2id_in(scratch, params, password, salt, dst)?;
    let eq = ct_eq(dst, expected_tag);
    computed.zeroize();
    Ok(eq)
}

#[allow(clippy::cast_possible_truncation)]
fn compute_h0(
    params: &Argon2Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
) -> [u8; 64] {
    let Some(mut h) = Blake2b::new(64) else {
        return [0u8; 64];
    };
    h.update(&params.lanes.to_le_bytes());
    h.update(&params.tag_len.to_le_bytes());
    h.update(&params.m_cost_kib.to_le_bytes());
    h.update(&params.t_cost.to_le_bytes());
    h.update(&ARGON2_VERSION.to_le_bytes());
    h.update(&(params.variant as u32).to_le_bytes());
    h.update(&(password.len() as u32).to_le_bytes());
    h.update(password);
    h.update(&(salt.len() as u32).to_le_bytes());
    h.update(salt);
    h.update(&(secret.len() as u32).to_le_bytes());
    h.update(secret);
    h.update(&(ad.len() as u32).to_le_bytes());
    h.update(ad);
    h.finalize_64()
}

/// RFC 9106 §3.3 variable-length hash `H'(X, out.len())`.
#[allow(clippy::cast_possible_truncation)]
fn blake2b_long(input: &[u8], out: &mut [u8]) {
    let out_len = out.len();
    let len_le = (out_len as u32).to_le_bytes();
    if out_len <= 64 {
        if let Some(mut h) = Blake2b::new(out_len) {
            h.update(&len_le);
            h.update(input);
            h.finalize_into(out);
        }
        return;
    }

    let mut v = [0u8; 64];
    if let Some(mut h) = Blake2b::new(64) {
        h.update(&len_le);
        h.update(input);
        h.finalize_into(&mut v);
    }
    if let Some(dst) = out.get_mut(..32) {
        dst.copy_from_slice(&v[..32]);
    }
    let mut pos = 32usize;
    while out_len - pos > 64 {
        if let Some(mut h) = Blake2b::new(64) {
            h.update(&v);
            h.finalize_into(&mut v);
        }
        if let Some(dst) = out.get_mut(pos..pos + 32) {
            dst.copy_from_slice(&v[..32]);
        }
        pos += 32;
    }
    let rem = out_len - pos;
    if let (Some(mut h), Some(dst)) = (Blake2b::new(rem), out.get_mut(pos..)) {
        h.update(&v);
        h.finalize_into(dst);
    }
    v.zeroize();
}

/// RFC 9106 §3.4.2 reference block index mapping.
fn index_alpha(
    pass: u32,
    slice: u32,
    index: usize,
    lane_len: usize,
    seg_len: usize,
    same_lane: bool,
    j1: u32,
) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if same_lane {
            (slice as usize) * seg_len + index - 1
        } else {
            (slice as usize) * seg_len - usize::from(index == 0)
        }
    } else if same_lane {
        lane_len - seg_len + index - 1
    } else {
        lane_len - seg_len - usize::from(index == 0)
    };

    let x = (u64::from(j1) * u64::from(j1)) >> 32;
    let y = ((ref_area_size as u64) * x) >> 32;
    #[allow(clippy::cast_possible_truncation)]
    let rel_pos = (ref_area_size - 1) - (y as usize);

    let start_pos = if pass != 0 && slice != SYNC_POINTS - 1 {
        ((slice as usize) + 1) * seg_len
    } else {
        0
    };

    (start_pos + rel_pos) % lane_len
}

#[inline]
const fn f_blamka(x: u64, y: u64) -> u64 {
    let xl = x & 0xFFFF_FFFF;
    let yl = y & 0xFFFF_FFFF;
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul(xl.wrapping_mul(yl)))
}

#[inline]
#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
const fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[inline]
const fn blamka_p(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);
    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

/// RFC 9106 §3.5 Argon2 compression function `G(X, Y)`.
#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
fn compress_g(x: &Argon2Block, y: &Argon2Block, out: &mut Argon2Block) {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x.0[i] ^ y.0[i];
    }
    let mut z = r;

    // Apply P row-wise (8 rows of 16 u64s).
    for row in 0..8 {
        let base = row * 16;
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[base..base + 16]);
        blamka_p(&mut v);
        z[base..base + 16].copy_from_slice(&v);
    }

    // Apply P column-wise (8 columns of 8 pairs = 16 u64s each).
    for col in 0..8 {
        let c = col * 2;
        let mut v = [
            z[c],
            z[c + 1],
            z[16 + c],
            z[16 + c + 1],
            z[32 + c],
            z[32 + c + 1],
            z[48 + c],
            z[48 + c + 1],
            z[64 + c],
            z[64 + c + 1],
            z[80 + c],
            z[80 + c + 1],
            z[96 + c],
            z[96 + c + 1],
            z[112 + c],
            z[112 + c + 1],
        ];
        blamka_p(&mut v);
        z[c] = v[0];
        z[c + 1] = v[1];
        z[16 + c] = v[2];
        z[16 + c + 1] = v[3];
        z[32 + c] = v[4];
        z[32 + c + 1] = v[5];
        z[48 + c] = v[6];
        z[48 + c + 1] = v[7];
        z[64 + c] = v[8];
        z[64 + c + 1] = v[9];
        z[80 + c] = v[10];
        z[80 + c + 1] = v[11];
        z[96 + c] = v[12];
        z[96 + c + 1] = v[13];
        z[112 + c] = v[14];
        z[112 + c + 1] = v[15];
    }

    for i in 0..128 {
        out.0[i] = z[i] ^ r[i];
    }
}

#[inline]
fn bytes_to_block(bytes: &[u8; 1024], block: &mut Argon2Block) {
    let (chunks, _) = bytes.as_chunks::<8>();
    for (slot, &chunk) in block.0.iter_mut().zip(chunks.iter()) {
        *slot = u64::from_le_bytes(chunk);
    }
}

#[inline]
fn block_to_bytes(block: &Argon2Block, out: &mut [u8; 1024]) {
    let (chunks, _) = out.as_chunks_mut::<8>();
    for (chunk, &w) in chunks.iter_mut().zip(block.0.iter()) {
        *chunk = w.to_le_bytes();
    }
}
