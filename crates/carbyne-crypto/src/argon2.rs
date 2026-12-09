//! RFC 9106 Argon2id (plus Argon2d and Argon2i) memory-hard password hashing and KDF.
//!
//! Zero hidden heap allocations: callers supply explicit working memory either as a typed
//! `&mut [Argon2Block]` buffer or carved transiently from an [`carbyne_alloc::Scratch`].
//! All working memory is deterministically wiped with volatile zeros before returning.
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use carbyne_alloc::{AllocError, Scratch};

use crate::blake2::Blake2b;
use crate::secret::Zeroize;
use crate::subtle::ct_eq;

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

        let Some(unit) = self.lanes.checked_mul(SYNC_POINTS) else {
            return 0;
        };

        if unit == 0 {
            return 0;
        }

        ((self.m_cost_kib / unit) * unit) as usize
    }
}

/// Error returned by Argon2 parameter validation or execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Argon2Error {
    InvalidVariant,
    InvalidLanes,
    InvalidTimeCost,
    InvalidMemoryCost,
    InvalidTagLen,
    SaltTooShort,
    InputTooLong,
    OutputLenMismatch,
    WorkspaceTooSmall,
    PasswordMismatch,
    Alloc(AllocError),
}

impl fmt::Display for Argon2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidVariant => "argon2id_in requires Argon2Variant::Argon2id",
            Self::InvalidLanes => "Argon2 lanes must be in 1..2^24",
            Self::InvalidTimeCost => "Argon2 time cost must be >= 1",
            Self::InvalidMemoryCost => "Argon2 memory cost must be >= 8 * lanes KiB",
            Self::InvalidTagLen => "Argon2 tag length must be >= 4 bytes",
            Self::SaltTooShort => "Argon2 salt must be >= 8 bytes",
            Self::InputTooLong => "Argon2 input or output slice exceeds 2^32 - 1 bytes",
            Self::OutputLenMismatch => "Argon2 output slice length does not match params.tag_len",
            Self::WorkspaceTooSmall => "Argon2 caller workspace has fewer blocks than required",
            Self::PasswordMismatch => "Argon2 password verification tag mismatch",
            Self::Alloc(_) => "Argon2 scratch allocation failed",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for Argon2Error {}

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

    if u32::try_from(password.len()).is_err()
        || u32::try_from(salt.len()).is_err()
        || u32::try_from(secret.len()).is_err()
        || u32::try_from(associated_data.len()).is_err()
        || u32::try_from(out.len()).is_err()
    {
        return Err(Argon2Error::InputTooLong);
    }

    if out.len() != params.tag_len as usize {
        return Err(Argon2Error::OutputLenMismatch);
    }

    let m_prime = params.required_blocks();
    let Some(mem) = workspace.get_mut(..m_prime) else {
        return Err(Argon2Error::WorkspaceTooSmall);
    };
    let _dit = crate::dit::DitGuard::enter();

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
    let mut r_scratch = Argon2Block::default();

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
                            compress_g(&zero_block, &addr_input, &mut tmp_block, &mut r_scratch);
                            compress_g(&zero_block, &tmp_block, &mut addr_block, &mut r_scratch);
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

                    if let (Some(prev_block), Some(ref_block)) = (
                        mem.get(lane * lane_len + prev_col),
                        mem.get(ref_lane * lane_len + ref_col),
                    ) {
                        compress_g(prev_block, ref_block, &mut tmp_block, &mut r_scratch);
                    }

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
    r_scratch.zeroize();
    for blk in mem.iter_mut() {
        blk.zeroize();
    }

    Ok(())
}

/// Computes Argon2 (`Argon2d`, `Argon2i`, or `Argon2id`) using working memory carved from an
/// [`carbyne_alloc::Scratch`].
pub fn argon2_in(
    scratch: &mut Scratch<'_>,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    associated_data: &[u8],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    let n_blocks = params.required_blocks();
    let mut scope = scratch.scope();
    let workspace = scope
        .alloc_zeroed::<Argon2Block>(n_blocks)
        .map_err(Argon2Error::Alloc)?;

    argon2_with_workspace(
        params,
        password,
        salt,
        secret,
        associated_data,
        workspace,
        out,
    )
}

/// Computes Argon2id using working memory carved from an [`carbyne_alloc::Scratch`].
///
/// Rejects non-`Argon2id` `params.variant` with [`Argon2Error::InvalidVariant`]; use [`argon2_in`]
/// when explicitly requesting `Argon2d` or `Argon2i`.
pub fn argon2id_in(
    scratch: &mut Scratch<'_>,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    if params.variant != Argon2Variant::Argon2id {
        return Err(Argon2Error::InvalidVariant);
    }

    argon2_in(scratch, params, password, salt, &[], &[], out)
}

/// Verifies a password against an expected Argon2id hash in constant time.
///
/// Returns `Ok(())` on match or `Err(Argon2Error::PasswordMismatch)` if the password does not
/// match `expected_tag`, preventing `Result<Choice, _>` `?`-operator misuse.
pub fn argon2id_verify_in(
    scratch: &mut Scratch<'_>,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    expected_tag: &[u8],
) -> Result<(), Argon2Error> {
    if params.variant != Argon2Variant::Argon2id {
        return Err(Argon2Error::InvalidVariant);
    }

    params.validate()?;
    if expected_tag.len() != params.tag_len as usize {
        return Err(Argon2Error::OutputLenMismatch);
    }

    let n_blocks = params.required_blocks();
    let mut scope = scratch.scope();
    let workspace = scope
        .alloc_zeroed::<Argon2Block>(n_blocks)
        .map_err(Argon2Error::Alloc)?;
    let computed = scope
        .alloc_zeroed::<u8>(expected_tag.len())
        .map_err(Argon2Error::Alloc)?;
    let res = argon2_with_workspace(params, password, salt, &[], &[], workspace, computed);

    if let Err(e) = res {
        computed.zeroize();
        return Err(e);
    }

    let ok = ct_eq(computed, expected_tag).to_bool();
    computed.zeroize();
    if ok {
        Ok(())
    } else {
        Err(Argon2Error::PasswordMismatch)
    }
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

/// RFC 9106 §3.5 Argon2 compression function `G(X, Y)` operating in place on caller-owned
/// scratch blocks `(out, r)` so zero 1 KiB temporaries remain on the stack.
#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
fn compress_g(x: &Argon2Block, y: &Argon2Block, out: &mut Argon2Block, r: &mut Argon2Block) {
    for i in 0..128 {
        let v = x.0[i] ^ y.0[i];
        r.0[i] = v;
        out.0[i] = v;
    }

    macro_rules! gb_idx {
        ($z:expr, $a:expr, $b:expr, $c:expr, $d:expr) => {{
            $z[$a] = f_blamka($z[$a], $z[$b]);
            $z[$d] = ($z[$d] ^ $z[$a]).rotate_right(32);
            $z[$c] = f_blamka($z[$c], $z[$d]);
            $z[$b] = ($z[$b] ^ $z[$c]).rotate_right(24);
            $z[$a] = f_blamka($z[$a], $z[$b]);
            $z[$d] = ($z[$d] ^ $z[$a]).rotate_right(16);
            $z[$c] = f_blamka($z[$c], $z[$d]);
            $z[$b] = ($z[$b] ^ $z[$c]).rotate_right(63);
        }};
    }

    macro_rules! p_idx {
        ($z:expr, $i0:expr, $i1:expr, $i2:expr, $i3:expr, $i4:expr, $i5:expr, $i6:expr, $i7:expr,
         $i8:expr, $i9:expr, $i10:expr, $i11:expr, $i12:expr, $i13:expr, $i14:expr, $i15:expr) => {{
            gb_idx!($z, $i0, $i4, $i8, $i12);
            gb_idx!($z, $i1, $i5, $i9, $i13);
            gb_idx!($z, $i2, $i6, $i10, $i14);
            gb_idx!($z, $i3, $i7, $i11, $i15);
            gb_idx!($z, $i0, $i5, $i10, $i15);
            gb_idx!($z, $i1, $i6, $i11, $i12);
            gb_idx!($z, $i2, $i7, $i8, $i13);
            gb_idx!($z, $i3, $i4, $i9, $i14);
        }};
    }

    // Apply P row-wise in place (8 rows of 16 u64s).
    for row in 0..8 {
        let b = row * 16;
        p_idx!(
            out.0,
            b,
            b + 1,
            b + 2,
            b + 3,
            b + 4,
            b + 5,
            b + 6,
            b + 7,
            b + 8,
            b + 9,
            b + 10,
            b + 11,
            b + 12,
            b + 13,
            b + 14,
            b + 15
        );
    }

    // Apply P column-wise in place (8 columns of 8 pairs = 16 u64s each).
    for col in 0..8 {
        let c = col * 2;
        p_idx!(
            out.0,
            c,
            c + 1,
            16 + c,
            16 + c + 1,
            32 + c,
            32 + c + 1,
            48 + c,
            48 + c + 1,
            64 + c,
            64 + c + 1,
            80 + c,
            80 + c + 1,
            96 + c,
            96 + c + 1,
            112 + c,
            112 + c + 1
        );
    }

    for i in 0..128 {
        out.0[i] ^= r.0[i];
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
