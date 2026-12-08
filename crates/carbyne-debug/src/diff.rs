//! Linear-space Myers $O(ND)$ diff, Patience diff, and unified diff formatter.

use core::hash::{Hash, Hasher};

use carbyne_alloc::{AllocError, Arena, Scratch};
use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

/// A contiguous edit operation between two sequences `a` and `b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiffOp {
    /// `a[a_start..a_start + len] == b[b_start..b_start + len]`.
    Equal {
        a_start: usize,
        b_start: usize,
        len: usize,
    },

    /// Delete `a[a_start..a_start + len]`.
    Delete { a_start: usize, len: usize },

    /// Insert `b[b_start..b_start + len]`.
    Insert { b_start: usize, len: usize },
}

/// Errors returned by diff computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffError {
    /// Destination arena ran out of space.
    Alloc(AllocError),

    /// Caller scratch buffer ran out of space.
    ScratchExhausted,
}

impl From<AllocError> for DiffError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl core::fmt::Display for DiffError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Alloc(e) => write!(f, "diff arena allocation failed: {e}"),
            Self::ScratchExhausted => f.write_str("diff scratch buffer exhausted"),
        }
    }
}

impl core::error::Error for DiffError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            Self::ScratchExhausted => None,
        }
    }
}

/// Dynamic builder backed by a fixed slice of [`DiffOp`]s inside `Scratch`, with coalescing.
struct OpCollector<'s> {
    buf: &'s mut [DiffOp],
    len: usize,
}

impl<'s> OpCollector<'s> {
    const fn new(buf: &'s mut [DiffOp]) -> Self {
        Self { buf, len: 0 }
    }

    fn push(&mut self, op: DiffOp) -> Result<(), DiffError> {
        let op_len = match op {
            DiffOp::Equal { len, .. } | DiffOp::Delete { len, .. } | DiffOp::Insert { len, .. } => {
                len
            }
        };

        if op_len == 0 {
            return Ok(());
        }

        if self.len > 0
            && let Some(last) = self.buf.get_mut(self.len - 1)
        {
            match (*last, op) {
                (
                    DiffOp::Equal {
                        a_start: a0,
                        b_start: b0,
                        len: l0,
                    },
                    DiffOp::Equal {
                        a_start: a1,
                        b_start: b1,
                        len: l1,
                    },
                ) if a0 + l0 == a1 && b0 + l0 == b1 => {
                    *last = DiffOp::Equal {
                        a_start: a0,
                        b_start: b0,
                        len: l0 + l1,
                    };

                    return Ok(());
                }
                (
                    DiffOp::Delete {
                        a_start: a0,
                        len: l0,
                    },
                    DiffOp::Delete {
                        a_start: a1,
                        len: l1,
                    },
                ) if a0 + l0 == a1 => {
                    *last = DiffOp::Delete {
                        a_start: a0,
                        len: l0 + l1,
                    };

                    return Ok(());
                }
                (
                    DiffOp::Insert {
                        b_start: b0,
                        len: l0,
                    },
                    DiffOp::Insert {
                        b_start: b1,
                        len: l1,
                    },
                ) if b0 + l0 == b1 => {
                    *last = DiffOp::Insert {
                        b_start: b0,
                        len: l0 + l1,
                    };

                    return Ok(());
                }
                _ => {}
            }
        }

        let Some(slot) = self.buf.get_mut(self.len) else {
            return Err(DiffError::ScratchExhausted);
        };

        *slot = op;
        self.len += 1;
        Ok(())
    }

    /// Normalizes any adjacent `Insert` followed by `Delete` into `Delete` followed by `Insert`.
    fn normalize_order(&mut self) {
        let mut i = 0usize;
        while i < self.len {
            let mut j = i;
            let mut del_start = usize::MAX;
            let mut del_len = 0usize;
            let mut ins_start = usize::MAX;
            let mut ins_len = 0usize;

            while j < self.len {
                match self.buf.get(j).copied() {
                    Some(DiffOp::Delete { a_start, len }) => {
                        if del_len == 0 {
                            del_start = a_start;
                        }

                        del_len += len;
                        j += 1;
                    }
                    Some(DiffOp::Insert { b_start, len }) => {
                        if ins_len == 0 {
                            ins_start = b_start;
                        }

                        ins_len += len;
                        j += 1;
                    }
                    _ => break,
                }
            }

            if j > i + 1 {
                let mut write = i;
                if del_len > 0 {
                    if let Some(slot) = self.buf.get_mut(write) {
                        *slot = DiffOp::Delete {
                            a_start: del_start,
                            len: del_len,
                        };
                    }

                    write += 1;
                }

                if ins_len > 0 {
                    if let Some(slot) = self.buf.get_mut(write) {
                        *slot = DiffOp::Insert {
                            b_start: ins_start,
                            len: ins_len,
                        };
                    }

                    write += 1;
                }

                let removed = j - write;
                if removed > 0 {
                    self.buf.copy_within(j..self.len, write);
                    self.len -= removed;
                }

                i = write;
            } else {
                i = j.max(i + 1);
            }
        }
    }

    fn as_slice(&self) -> &[DiffOp] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

/// Finds the middle snake of `(a, b)` using Myers' linear-space forward/backward search.
///
/// Returns `(x, y, u, v)` where `(x, y) -> (u, v)` is the middle snake (possibly 0-length
/// diagonal if `x == u && y == v`).
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::suspicious_operation_groupings,
    clippy::too_many_lines
)]
fn find_middle_snake<T: Eq>(
    a: &[T],
    b: &[T],
    vf: &mut [isize],
    vb: &mut [isize],
) -> (usize, usize, usize, usize) {
    let n = a.len() as isize;
    let m = b.len() as isize;
    let delta = n - m;
    let odd = (delta & 1) != 0;
    let max_d = (n + m + 1) / 2;
    let offset = max_d + 1;

    if let Some(slot) = vf.get_mut((offset + 1) as usize) {
        *slot = 0;
    }

    if let Some(slot) = vb.get_mut((offset + 1) as usize) {
        *slot = 0;
    }

    for d in 0..=max_d {
        // Forward step
        let mut k = -d;
        while k <= d {
            let down = k == -d
                || (k != d
                    && vf.get((offset + k - 1) as usize).copied().unwrap_or(0)
                        < vf.get((offset + k + 1) as usize).copied().unwrap_or(0));
            let x_start = if down {
                vf.get((offset + k + 1) as usize).copied().unwrap_or(0)
            } else {
                vf.get((offset + k - 1) as usize).copied().unwrap_or(0) + 1
            };

            let y_start = x_start - k;

            let mut x = x_start;
            let mut y = y_start;
            if x >= 0
                && y >= 0
                && let (Some(a_tail), Some(b_tail)) = (a.get(x as usize..), b.get(y as usize..))
            {
                let adv = a_tail
                    .iter()
                    .zip(b_tail.iter())
                    .take_while(|(ea, eb)| ea == eb)
                    .count() as isize;
                x += adv;
                y += adv;
            }

            if let Some(slot) = vf.get_mut((offset + k) as usize) {
                *slot = x;
            }

            if odd && k >= delta - (d - 1) && k <= delta + (d - 1) {
                let back_k = delta - k;
                let bx_rev = vb.get((offset + back_k) as usize).copied().unwrap_or(0);
                if x + bx_rev >= n {
                    return (
                        x_start.max(0) as usize,
                        y_start.max(0) as usize,
                        x.max(0) as usize,
                        y.max(0) as usize,
                    );
                }
            }

            k += 2;
        }

        // Backward step (indexed symmetrically from bottom-right `(n, m)`).
        let mut k = -d;
        while k <= d {
            let up = k == -d
                || (k != d
                    && vb.get((offset + k - 1) as usize).copied().unwrap_or(0)
                        < vb.get((offset + k + 1) as usize).copied().unwrap_or(0));
            let bx_start = if up {
                vb.get((offset + k + 1) as usize).copied().unwrap_or(0)
            } else {
                vb.get((offset + k - 1) as usize).copied().unwrap_or(0) + 1
            };

            let by_start = bx_start - k;

            let mut bx = bx_start;
            let mut by = by_start;
            if bx >= 0
                && by >= 0
                && bx < n
                && by < m
                && let (Some(a_head), Some(b_head)) =
                    (a.get(..(n - bx) as usize), b.get(..(m - by) as usize))
            {
                let adv = a_head
                    .iter()
                    .rev()
                    .zip(b_head.iter().rev())
                    .take_while(|(ea, eb)| ea == eb)
                    .count() as isize;
                bx += adv;
                by += adv;
            }

            if let Some(slot) = vb.get_mut((offset + k) as usize) {
                *slot = bx;
            }

            if !odd && k >= delta - d && k <= delta + d {
                let fwd_k = delta - k;
                let fx = vf.get((offset + fwd_k) as usize).copied().unwrap_or(0);
                if fx + bx >= n {
                    let u = (n - bx_start).clamp(0, n) as usize;
                    let v = (m - by_start).clamp(0, m) as usize;
                    let x = (n - bx).clamp(0, n) as usize;
                    let y = (m - by).clamp(0, m) as usize;
                    return (x, y, u, v);
                }
            }

            k += 2;
        }
    }

    (0, 0, 0, 0)
}

#[allow(clippy::many_single_char_names, clippy::suspicious_operation_groupings)]
fn myers_recurse<T: Eq>(
    a: &[T],
    a_off: usize,
    b: &[T],
    b_off: usize,
    vf: &mut [isize],
    vb: &mut [isize],
    out: &mut OpCollector<'_>,
) -> Result<(), DiffError> {
    // Strip common prefix
    let mut prefix = 0usize;
    let min_len = a.len().min(b.len());
    while prefix < min_len && a.get(prefix) == b.get(prefix) {
        prefix += 1;
    }

    if prefix > 0 {
        out.push(DiffOp::Equal {
            a_start: a_off,
            b_start: b_off,
            len: prefix,
        })?;
    }

    let a_rem = a.get(prefix..).unwrap_or(&[]);
    let b_rem = b.get(prefix..).unwrap_or(&[]);
    let a_rem_off = a_off + prefix;
    let b_rem_off = b_off + prefix;

    // Strip common suffix
    let mut suffix = 0usize;
    let rem_min = a_rem.len().min(b_rem.len());
    while suffix < rem_min
        && a_rem.get(a_rem.len() - 1 - suffix) == b_rem.get(b_rem.len() - 1 - suffix)
    {
        suffix += 1;
    }

    let a_mid = a_rem.get(..a_rem.len() - suffix).unwrap_or(&[]);
    let b_mid = b_rem.get(..b_rem.len() - suffix).unwrap_or(&[]);

    if a_mid.is_empty() {
        if !b_mid.is_empty() {
            out.push(DiffOp::Insert {
                b_start: b_rem_off,
                len: b_mid.len(),
            })?;
        }
    } else if b_mid.is_empty() {
        out.push(DiffOp::Delete {
            a_start: a_rem_off,
            len: a_mid.len(),
        })?;
    } else {
        let (x, y, u, v) = find_middle_snake(a_mid, b_mid, vf, vb);
        let no_progress = (u == 0 && v == 0) || (x == a_mid.len() && y == b_mid.len());
        if no_progress {
            out.push(DiffOp::Delete {
                a_start: a_rem_off,
                len: a_mid.len(),
            })?;

            out.push(DiffOp::Insert {
                b_start: b_rem_off,
                len: b_mid.len(),
            })?;
        } else {
            myers_recurse(
                a_mid.get(..x).unwrap_or(&[]),
                a_rem_off,
                b_mid.get(..y).unwrap_or(&[]),
                b_rem_off,
                vf,
                vb,
                out,
            )?;

            if u > x {
                out.push(DiffOp::Equal {
                    a_start: a_rem_off + x,
                    b_start: b_rem_off + y,
                    len: u - x,
                })?;
            }

            myers_recurse(
                a_mid.get(u..).unwrap_or(&[]),
                a_rem_off + u,
                b_mid.get(v..).unwrap_or(&[]),
                b_rem_off + v,
                vf,
                vb,
                out,
            )?;
        }
    }

    if suffix > 0 {
        out.push(DiffOp::Equal {
            a_start: a_rem_off + a_mid.len(),
            b_start: b_rem_off + b_mid.len(),
            len: suffix,
        })?;
    }

    Ok(())
}

/// Computes a shortest edit script between `a` and `b` using linear-space Myers $O(ND)$ diff.
///
/// Temporary working buffers live in `scratch` (restored on return); final coalesced [`DiffOp`]s
/// are allocated exact-fit in `arena`.
pub fn myers_diff_in<'a, T: Eq>(
    a: &[T],
    b: &[T],
    arena: &mut Arena<'a>,
    scratch: &mut Scratch<'_>,
) -> Result<&'a [DiffOp], DiffError> {
    let mut scope = scratch.scope();
    let max_ops = a.len().saturating_add(b.len()).saturating_add(2);
    let op_buf = scope
        .alloc_copied(
            max_ops,
            DiffOp::Equal {
                a_start: 0,
                b_start: 0,
                len: 0,
            },
        )
        .map_err(|_| DiffError::ScratchExhausted)?;
    let v_len = a.len().saturating_add(b.len()).saturating_add(5);
    let vf = scope
        .alloc_copied(v_len, 0isize)
        .map_err(|_| DiffError::ScratchExhausted)?;
    let vb = scope
        .alloc_copied(v_len, 0isize)
        .map_err(|_| DiffError::ScratchExhausted)?;

    let mut collector = OpCollector::new(op_buf);
    myers_recurse(a, 0, b, 0, vf, vb, &mut collector)?;
    collector.normalize_order();

    let final_slice = collector.as_slice();
    let dest = arena.alloc_copied(
        final_slice.len(),
        DiffOp::Equal {
            a_start: 0,
            b_start: 0,
            len: 0,
        },
    )?;

    dest.copy_from_slice(final_slice);
    Ok(dest)
}

// ---------------------------------------------------------------------------
// Patience Diff (unique-common anchors + LIS + Myers fallback)
// ---------------------------------------------------------------------------

fn hash_item<T: Hash>(item: &T) -> u64 {
    let mut h = carbyne_hash::Xxh3Hasher64::new();
    item.hash(&mut h);
    h.finish()
}

#[derive(Clone, Copy)]
struct UniqueSlot {
    hash: u64,
    a_idx: u32,
    b_idx: u32,
    a_count: u8,
    b_count: u8,
}

impl UniqueSlot {
    const EMPTY: Self = Self {
        hash: 0,
        a_idx: 0,
        b_idx: 0,
        a_count: 0,
        b_count: 0,
    };

    #[inline]
    const fn is_empty(self) -> bool {
        self.a_count == 0 && self.b_count == 0
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::suspicious_operation_groupings,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
fn patience_recurse<T: Eq + Hash>(
    a: &[T],
    a_off: usize,
    b: &[T],
    b_off: usize,
    vf: &mut [isize],
    vb: &mut [isize],
    scratch_arena: &mut Arena<'_>,
    out: &mut OpCollector<'_>,
) -> Result<(), DiffError> {
    // Strip common prefix
    let mut prefix = 0usize;
    let min_len = a.len().min(b.len());
    while prefix < min_len && a.get(prefix) == b.get(prefix) {
        prefix += 1;
    }

    if prefix > 0 {
        out.push(DiffOp::Equal {
            a_start: a_off,
            b_start: b_off,
            len: prefix,
        })?;
    }

    let a_rem = a.get(prefix..).unwrap_or(&[]);
    let b_rem = b.get(prefix..).unwrap_or(&[]);
    let a_rem_off = a_off + prefix;
    let b_rem_off = b_off + prefix;

    // Strip common suffix
    let mut suffix = 0usize;
    let rem_min = a_rem.len().min(b_rem.len());
    while suffix < rem_min
        && a_rem.get(a_rem.len() - 1 - suffix) == b_rem.get(b_rem.len() - 1 - suffix)
    {
        suffix += 1;
    }

    let a_mid = a_rem.get(..a_rem.len() - suffix).unwrap_or(&[]);
    let b_mid = b_rem.get(..b_rem.len() - suffix).unwrap_or(&[]);

    if a_mid.is_empty() {
        if !b_mid.is_empty() {
            out.push(DiffOp::Insert {
                b_start: b_rem_off,
                len: b_mid.len(),
            })?;
        }
    } else if b_mid.is_empty() {
        out.push(DiffOp::Delete {
            a_start: a_rem_off,
            len: a_mid.len(),
        })?;
    } else if a_mid.len() > u32::MAX as usize || b_mid.len() > u32::MAX as usize {
        myers_recurse(a_mid, a_rem_off, b_mid, b_rem_off, vf, vb, out)?;
    } else {
        // Find unique common elements and their patience LIS in a nested scratch scope.
        // We store anchors `(a_idx, b_idx)` in a scope-owned buffer, then drop hash table
        // before recursing into gaps by copying only the anchors if needed.
        let cap = a_mid
            .len()
            .saturating_mul(2)
            .max(16)
            .checked_next_power_of_two()
            .unwrap_or(16);
        let mask = cap - 1;
        let table = scratch_arena
            .alloc_copied(cap, UniqueSlot::EMPTY)
            .map_err(|_| DiffError::ScratchExhausted)?;

        // Insert `a_mid` items
        for (i, item) in a_mid.iter().enumerate() {
            let h = hash_item(item);
            let mut idx = (h as usize) & mask;
            while let Some(slot) = table.get_mut(idx) {
                if slot.is_empty() {
                    slot.hash = h;
                    slot.a_idx = i as u32;
                    slot.a_count = 1;
                    break;
                }

                if slot.hash == h && a_mid.get(slot.a_idx as usize) == Some(item) {
                    slot.a_count = slot.a_count.saturating_add(1);
                    break;
                }

                idx = (idx + 1) & mask;
            }
        }

        // Match `b_mid` items against `a_mid` table
        for (j, item) in b_mid.iter().enumerate() {
            let h = hash_item(item);
            let mut idx = (h as usize) & mask;
            while let Some(slot) = table.get_mut(idx) {
                if slot.is_empty() {
                    break;
                }

                if slot.hash == h && a_mid.get(slot.a_idx as usize) == Some(item) {
                    if slot.b_count == 0 {
                        slot.b_idx = j as u32;
                    }

                    slot.b_count = slot.b_count.saturating_add(1);
                    break;
                }

                idx = (idx + 1) & mask;
            }
        }

        // Collect unique matches ordered by `a_idx`
        let max_matches = a_mid.len().min(b_mid.len());
        let matches = scratch_arena
            .alloc_copied(max_matches, (0u32, 0u32))
            .map_err(|_| DiffError::ScratchExhausted)?;
        let mut match_count = 0usize;

        for (i, item) in a_mid.iter().enumerate() {
            let h = hash_item(item);
            let mut idx = (h as usize) & mask;
            while let Some(slot) = table.get(idx).copied() {
                if slot.is_empty() {
                    break;
                }

                if slot.hash == h && a_mid.get(slot.a_idx as usize) == Some(item) {
                    if slot.a_count == 1
                        && slot.b_count == 1
                        && slot.a_idx as usize == i
                        && let Some(m) = matches.get_mut(match_count)
                    {
                        *m = (slot.a_idx, slot.b_idx);
                        match_count += 1;
                    }

                    break;
                }

                idx = (idx + 1) & mask;
            }
        }

        if match_count == 0 {
            myers_recurse(a_mid, a_rem_off, b_mid, b_rem_off, vf, vb, out)?;
        } else {
            // Patience LIS over `matches[..match_count]` by increasing `b_idx`.
            let pile_tops = scratch_arena
                .alloc_copied(match_count, 0usize)
                .map_err(|_| DiffError::ScratchExhausted)?;
            let prev_link = scratch_arena
                .alloc_copied(match_count, usize::MAX)
                .map_err(|_| DiffError::ScratchExhausted)?;
            let mut num_piles = 0usize;

            for m_idx in 0..match_count {
                let b_val = matches.get(m_idx).map_or(0, |p| p.1);
                // Lower-bound binary search on `pile_tops[..num_piles]`
                let mut lo = 0usize;
                let mut hi = num_piles;

                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let mid_m = pile_tops.get(mid).copied().unwrap_or(0);
                    let mid_b = matches.get(mid_m).map_or(0, |p| p.1);

                    if mid_b < b_val {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }

                if lo > 0
                    && let Some(prev) = prev_link.get_mut(m_idx)
                {
                    *prev = pile_tops.get(lo - 1).copied().unwrap_or(usize::MAX);
                }

                if let Some(slot) = pile_tops.get_mut(lo) {
                    *slot = m_idx;
                }

                if lo == num_piles {
                    num_piles += 1;
                }
            }

            // Reconstruct LIS into `lis` in forward order.
            let lis = scratch_arena
                .alloc_copied(num_piles, (0usize, 0usize))
                .map_err(|_| DiffError::ScratchExhausted)?;
            let mut cur = pile_tops.get(num_piles - 1).copied().unwrap_or(usize::MAX);
            for slot_idx in (0..num_piles).rev() {
                if let (Some(dst), Some(&(ai, bi))) = (lis.get_mut(slot_idx), matches.get(cur)) {
                    *dst = (ai as usize, bi as usize);
                }

                cur = prev_link.get(cur).copied().unwrap_or(usize::MAX);
            }

            // Recurse on gaps between anchors using Myers (bounded scratch, no nested hash tables).
            let mut prev_a = 0usize;
            let mut prev_b = 0usize;
            for &(ai, bi) in lis.iter() {
                if ai > prev_a || bi > prev_b {
                    myers_recurse(
                        a_mid.get(prev_a..ai).unwrap_or(&[]),
                        a_rem_off + prev_a,
                        b_mid.get(prev_b..bi).unwrap_or(&[]),
                        b_rem_off + prev_b,
                        vf,
                        vb,
                        out,
                    )?;
                }

                out.push(DiffOp::Equal {
                    a_start: a_rem_off + ai,
                    b_start: b_rem_off + bi,
                    len: 1,
                })?;

                prev_a = ai + 1;
                prev_b = bi + 1;
            }

            if prev_a < a_mid.len() || prev_b < b_mid.len() {
                myers_recurse(
                    a_mid.get(prev_a..).unwrap_or(&[]),
                    a_rem_off + prev_a,
                    b_mid.get(prev_b..).unwrap_or(&[]),
                    b_rem_off + prev_b,
                    vf,
                    vb,
                    out,
                )?;
            }
        }
    }

    if suffix > 0 {
        out.push(DiffOp::Equal {
            a_start: a_rem_off + a_mid.len(),
            b_start: b_rem_off + b_mid.len(),
            len: suffix,
        })?;
    }

    Ok(())
}

/// Computes a diff between `a` and `b` using Patience Diff (unique-common LIS anchors + Myers).
///
/// Temporary working buffers live in `scratch`; final coalesced [`DiffOp`]s are allocated in `arena`.
pub fn patience_diff_in<'a, T: Eq + Hash>(
    a: &[T],
    b: &[T],
    arena: &mut Arena<'a>,
    scratch: &mut Scratch<'_>,
) -> Result<&'a [DiffOp], DiffError> {
    let mut scope = scratch.scope();
    let max_ops = a.len().saturating_add(b.len()).saturating_add(2);
    let op_buf = scope
        .alloc_copied(
            max_ops,
            DiffOp::Equal {
                a_start: 0,
                b_start: 0,
                len: 0,
            },
        )
        .map_err(|_| DiffError::ScratchExhausted)?;
    let v_len = a.len().saturating_add(b.len()).saturating_add(5);
    let vf = scope
        .alloc_copied(v_len, 0isize)
        .map_err(|_| DiffError::ScratchExhausted)?;
    let vb = scope
        .alloc_copied(v_len, 0isize)
        .map_err(|_| DiffError::ScratchExhausted)?;

    let mut collector = OpCollector::new(op_buf);
    patience_recurse(a, 0, b, 0, vf, vb, &mut scope, &mut collector)?;
    collector.normalize_order();

    let final_slice = collector.as_slice();
    let dest = arena.alloc_copied(
        final_slice.len(),
        DiffOp::Equal {
            a_start: 0,
            b_start: 0,
            len: 0,
        },
    )?;

    dest.copy_from_slice(final_slice);
    Ok(dest)
}

// ---------------------------------------------------------------------------
// Unified diff formatter (`---` / `+++` / `@@ -a,b +c,d @@`)
// ---------------------------------------------------------------------------

fn put_usize_dec(mut n: usize, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    if n == 0 {
        return out.put_u8(b'0');
    }

    while n > 0 && i > 0 {
        i -= 1;
        #[allow(clippy::cast_possible_truncation)]
        let digit = b'0' + (n % 10) as u8;
        if let Some(slot) = buf.get_mut(i) {
            *slot = digit;
        }

        n /= 10;
    }

    if let Some(slice) = buf.get(i..) {
        let _ = out.put_slice(slice)?;
    }

    Ok(())
}

/// Formats `ops` over line slices `a` and `b` in standard unified diff format.
///
/// Writes nothing and returns `Ok(0)` when `ops` contains no changes.
#[allow(clippy::too_many_lines)]
pub fn format_unified_diff(
    a_label: &str,
    b_label: &str,
    a: &[&str],
    b: &[&str],
    ops: &[DiffOp],
    context_lines: usize,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let start_len = out.len();
    let has_changes = ops.iter().any(|op| !matches!(op, DiffOp::Equal { .. }));
    if !has_changes {
        return Ok(0);
    }

    let _ = out.put_slice(b"--- ")?;
    let _ = out.put_slice(a_label.as_bytes())?;
    out.put_u8(b'\n')?;
    let _ = out.put_slice(b"+++ ")?;
    let _ = out.put_slice(b_label.as_bytes())?;
    out.put_u8(b'\n')?;

    // Find non-equal op ranges grouped into hunks whenever intervening Equal <= 2 * context_lines.
    let mut idx = 0usize;
    while idx < ops.len() {
        // Skip leading Equal ops until first change
        while let Some(DiffOp::Equal { .. }) = ops.get(idx) {
            idx += 1;
        }

        if idx >= ops.len() {
            break;
        }

        // Expand hunk forward across small Equal gaps
        let hunk_first = idx;
        let mut hunk_last = idx;
        let mut scan = idx + 1;

        while scan < ops.len() {
            match ops.get(scan).copied() {
                Some(DiffOp::Equal { len, .. }) => {
                    // Check if there is another change after this Equal
                    let has_more_changes = ops
                        .get(scan + 1..)
                        .unwrap_or(&[])
                        .iter()
                        .any(|op| !matches!(op, DiffOp::Equal { .. }));
                    if has_more_changes && len <= context_lines.saturating_mul(2) {
                        scan += 1;
                    } else {
                        break;
                    }
                }
                Some(_) => {
                    hunk_last = scan;
                    scan += 1;
                }
                None => break,
            }
        }

        // Determine leading context from op immediately before `hunk_first`
        let lead_ctx = if hunk_first > 0 {
            match ops.get(hunk_first - 1).copied() {
                Some(DiffOp::Equal {
                    a_start,
                    b_start,
                    len,
                }) => {
                    let take = len.min(context_lines);
                    Some((a_start + len - take, b_start + len - take, take))
                }
                _ => None,
            }
        } else {
            None
        };

        // Determine trailing context from op immediately after `hunk_last`
        let trail_ctx = match ops.get(hunk_last + 1).copied() {
            Some(DiffOp::Equal {
                a_start,
                b_start,
                len,
            }) => {
                let take = len.min(context_lines);
                Some((a_start, b_start, take))
            }
            _ => None,
        };

        // Compute hunk a_start, a_count, b_start, b_count
        let mut a_start_opt: Option<usize> = None;
        let mut b_start_opt: Option<usize> = None;
        let mut a_count = 0usize;
        let mut b_count = 0usize;

        if let Some((la, lb, len)) = lead_ctx
            && len > 0
        {
            a_start_opt = Some(la);
            b_start_opt = Some(lb);
            a_count += len;
            b_count += len;
        }

        for op_idx in hunk_first..=hunk_last {
            match ops.get(op_idx).copied() {
                Some(DiffOp::Equal {
                    a_start,
                    b_start,
                    len,
                }) => {
                    if a_start_opt.is_none() {
                        a_start_opt = Some(a_start);
                    }

                    if b_start_opt.is_none() {
                        b_start_opt = Some(b_start);
                    }

                    a_count += len;
                    b_count += len;
                }
                Some(DiffOp::Delete { a_start, len }) => {
                    if a_start_opt.is_none() {
                        a_start_opt = Some(a_start);
                    }

                    a_count += len;
                }
                Some(DiffOp::Insert { b_start, len }) => {
                    if b_start_opt.is_none() {
                        b_start_opt = Some(b_start);
                    }

                    b_count += len;
                }
                None => {}
            }
        }

        if let Some((ta, tb, len)) = trail_ctx
            && len > 0
        {
            if a_start_opt.is_none() {
                a_start_opt = Some(ta);
            }

            if b_start_opt.is_none() {
                b_start_opt = Some(tb);
            }

            a_count += len;
            b_count += len;
        }

        // Fall back to adjacent op positions when one side has 0 lines in the hunk
        let a_zero_pos = a_start_opt.unwrap_or_else(|| {
            if hunk_first > 0 {
                match ops.get(hunk_first - 1).copied() {
                    Some(DiffOp::Equal { a_start, len, .. }) => a_start + len,
                    _ => 0,
                }
            } else {
                0
            }
        });

        let b_zero_pos = b_start_opt.unwrap_or_else(|| {
            if hunk_first > 0 {
                match ops.get(hunk_first - 1).copied() {
                    Some(DiffOp::Equal { b_start, len, .. }) => b_start + len,
                    _ => 0,
                }
            } else {
                0
            }
        });

        // GNU unified diff 1-based numbering: empty range uses line number directly, else +1.
        let left_hdr_start = if a_count == 0 {
            a_zero_pos
        } else {
            a_zero_pos + 1
        };

        let right_hdr_start = if b_count == 0 {
            b_zero_pos
        } else {
            b_zero_pos + 1
        };

        let _ = out.put_slice(b"@@ -")?;
        put_usize_dec(left_hdr_start, out)?;
        out.put_u8(b',')?;
        put_usize_dec(a_count, out)?;
        let _ = out.put_slice(b" +")?;
        put_usize_dec(right_hdr_start, out)?;
        out.put_u8(b',')?;
        put_usize_dec(b_count, out)?;
        let _ = out.put_slice(b" @@\n")?;

        if let Some((la, _, len)) = lead_ctx {
            for i in la..(la + len) {
                out.put_u8(b' ')?;
                if let Some(&line) = a.get(i) {
                    let _ = out.put_slice(line.as_bytes())?;
                }

                out.put_u8(b'\n')?;
            }
        }

        for op_idx in hunk_first..=hunk_last {
            match ops.get(op_idx).copied() {
                Some(DiffOp::Equal { a_start, len, .. }) => {
                    for i in a_start..(a_start + len) {
                        out.put_u8(b' ')?;
                        if let Some(&line) = a.get(i) {
                            let _ = out.put_slice(line.as_bytes())?;
                        }

                        out.put_u8(b'\n')?;
                    }
                }
                Some(DiffOp::Delete { a_start, len }) => {
                    for i in a_start..(a_start + len) {
                        out.put_u8(b'-')?;
                        if let Some(&line) = a.get(i) {
                            let _ = out.put_slice(line.as_bytes())?;
                        }

                        out.put_u8(b'\n')?;
                    }
                }
                Some(DiffOp::Insert { b_start, len }) => {
                    for i in b_start..(b_start + len) {
                        out.put_u8(b'+')?;
                        if let Some(&line) = b.get(i) {
                            let _ = out.put_slice(line.as_bytes())?;
                        }

                        out.put_u8(b'\n')?;
                    }
                }
                None => {}
            }
        }

        if let Some((ta, _, len)) = trail_ctx {
            for i in ta..(ta + len) {
                out.put_u8(b' ')?;
                if let Some(&line) = a.get(i) {
                    let _ = out.put_slice(line.as_bytes())?;
                }

                out.put_u8(b'\n')?;
            }
        }

        idx = hunk_last + 1;
    }

    Ok(out.len() - start_len)
}
