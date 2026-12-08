//! Zero-heap high-performance sorting, selection, and graph algorithms.
//!
//! - [`pdqsort`] / [`pdqsort_by`] / [`pdqsort_by_key`]: Pattern-Defeating Quicksort
//!   ($O(n \log n)$ worst-case via heapsort fallback, $O(n)$ on sorted/reverse/few-unique inputs).
//! - [`stable_sort_in`] / [`stable_sort_by_in`]: Caller-`Arena` natural merge sort (zero implicit heap).
//! - [`radix_sort_u32_in`] / [`radix_sort_u64_in`] / [`radix_sort_by_key_u64_in`]: 8-bit LSB radix
//!   sort skipping constant byte passes.
//! - [`quickselect`] / [`quickselect_by`]: Introselect ($O(n)$ expected, $O(n \log n)$ worst case).
//! - [`topo_sort_in`]: Deterministic Kahn's topological sort over CSR adjacency lists.

#![allow(clippy::many_single_char_names)]

use core::cmp::Ordering;
use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

// =============================================================================
// Insertion Sort & Heapsort Building Blocks
// =============================================================================

const INSERTION_THRESHOLD: usize = 24;

#[inline]
fn is_less<T, F>(slice: &[T], i: usize, j: usize, cmp: &mut F) -> bool
where
    F: FnMut(&T, &T) -> Ordering,
{
    match (slice.get(i), slice.get(j)) {
        (Some(a), Some(b)) => cmp(a, b) == Ordering::Less,
        _ => false,
    }
}

fn insertion_sort_by<T, F>(slice: &mut [T], cmp: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    for i in 1..slice.len() {
        let mut j = i;
        while j > 0 && is_less(slice, j, j - 1, cmp) {
            slice.swap(j, j - 1);
            j -= 1;
        }
    }
}

/// Partial insertion sort bounded by `max_moves`. Returns `true` if slice is now sorted.
fn partial_insertion_sort_by<T, F>(slice: &mut [T], cmp: &mut F) -> bool
where
    F: FnMut(&T, &T) -> Ordering,
{
    const MAX_MOVES: usize = 8;
    let mut moves = 0usize;
    for i in 1..slice.len() {
        let mut j = i;
        if j > 0 && is_less(slice, j, j - 1, cmp) {
            while j > 0 && is_less(slice, j, j - 1, cmp) {
                slice.swap(j, j - 1);
                j -= 1;
                moves += 1;
                if moves > MAX_MOVES {
                    return false;
                }
            }
        }
    }

    true
}

fn sift_down_by<T, F>(slice: &mut [T], mut root: usize, end: usize, cmp: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }

        let right = left + 1;
        let child = if right < end && is_less(slice, left, right, cmp) {
            right
        } else {
            left
        };

        if !is_less(slice, root, child, cmp) {
            break;
        }

        slice.swap(root, child);
        root = child;
    }
}

fn heapsort_by<T, F>(slice: &mut [T], cmp: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let n = slice.len();
    if n <= 1 {
        return;
    }

    for start in (0..n / 2).rev() {
        sift_down_by(slice, start, n, cmp);
    }

    for end in (1..n).rev() {
        slice.swap(0, end);
        sift_down_by(slice, 0, end, cmp);
    }
}

#[inline]
fn sort3<T, F>(slice: &mut [T], a: usize, b: usize, c: usize, cmp: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    if is_less(slice, b, a, cmp) {
        slice.swap(a, b);
    }

    if is_less(slice, c, b, cmp) {
        slice.swap(b, c);
        if is_less(slice, b, a, cmp) {
            slice.swap(a, b);
        }
    }
}

/// Chooses pivot into `slice[0]` using median-of-3 or Tukey ninther.
/// Returns `true` if the sampled elements were already in ascending order.
fn choose_pivot<T, F>(slice: &mut [T], cmp: &mut F) -> bool
where
    F: FnMut(&T, &T) -> Ordering,
{
    let len = slice.len();
    invariant!(len >= 8);
    let mid = len / 2;
    let last = len - 1;
    let mut swaps = 0u32;

    let mut sort2 = |s: &mut [T], a: usize, b: usize| {
        if is_less(s, b, a, cmp) {
            s.swap(a, b);
            swaps += 1;
        }
    };

    if len >= 128 {
        let s = len / 8;
        let (a, b, c) = (0, s, s * 2);
        let (d, e, f) = (mid - s, mid, mid + s);
        let (g, h, i) = (last - s * 2, last - s, last);
        sort2(slice, a, b);
        sort2(slice, b, c);
        sort2(slice, a, b);
        sort2(slice, d, e);
        sort2(slice, e, f);
        sort2(slice, d, e);
        sort2(slice, g, h);
        sort2(slice, h, i);
        sort2(slice, g, h);
        sort2(slice, b, e);
        sort2(slice, e, h);
        sort2(slice, b, e);
        slice.swap(0, e);
    } else {
        sort2(slice, 0, mid);
        sort2(slice, mid, last);
        sort2(slice, 0, mid);
        slice.swap(0, mid);
    }

    swaps == 0
}

/// Partitions `slice` around `slice[0]`: left `< pivot`, right `>= pivot` (or `<=` / `>`).
/// Returns `(pivot_pos, was_already_partitioned)`.
fn partition_right<T, F>(slice: &mut [T], cmp: &mut F) -> (usize, bool)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let len = slice.len();
    invariant!(len >= 2);
    let mut l = 1usize;
    let mut r = len;

    while l < r && is_less(slice, l, 0, cmp) {
        l += 1;
    }

    while r > l && !is_less(slice, r - 1, 0, cmp) {
        r -= 1;
    }

    let already_partitioned = l >= r;

    while l < r {
        r -= 1;
        slice.swap(l, r);
        l += 1;
        while l < r && is_less(slice, l, 0, cmp) {
            l += 1;
        }

        while r > l && !is_less(slice, r - 1, 0, cmp) {
            r -= 1;
        }
    }

    let pivot_pos = l - 1;
    slice.swap(0, pivot_pos);
    (pivot_pos, already_partitioned)
}

/// Partitions elements equal to `slice[0]` to the left (`<= pivot` on left, `> pivot` on right).
fn partition_equal<T, F>(slice: &mut [T], cmp: &mut F) -> usize
where
    F: FnMut(&T, &T) -> Ordering,
{
    let len = slice.len();
    let mut l = 1usize;
    let mut r = len;

    loop {
        while l < r && !is_less(slice, 0, l, cmp) {
            l += 1;
        }

        while r > l && is_less(slice, 0, r - 1, cmp) {
            r -= 1;
        }

        if l >= r {
            break;
        }

        r -= 1;
        slice.swap(l, r);
        l += 1;
    }

    l
}

/// Deterministic pattern breaker (XOR-shift mix) on highly unbalanced partitions.
fn break_patterns<T>(slice: &mut [T]) {
    let len = slice.len();
    if len < 8 {
        return;
    }

    let mut seed = len as u64 ^ 0x9e37_79b9_7f4a_7c15;
    let mut next_idx = |bound: usize| -> usize {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;

        #[allow(clippy::cast_possible_truncation)]
        {
            (seed as usize) % bound
        }
    };

    let mid = len / 2;
    let half = len / 4;
    if half > 0 {
        let a = next_idx(half);
        let b = mid + next_idx(half);
        slice.swap(0, a);
        slice.swap(mid, b);
        slice.swap(len - 1, len - 1 - next_idx(half));
    }
}

fn pdqsort_recurse<'a, T, F>(
    mut slice: &'a mut [T],
    mut pred: Option<&'a T>,
    mut limit: u32,
    cmp: &mut F,
) where
    F: FnMut(&T, &T) -> Ordering,
{
    let mut was_balanced = true;
    let mut was_partitioned = true;

    loop {
        let len = slice.len();
        if len <= INSERTION_THRESHOLD {
            insertion_sort_by(slice, cmp);
            return;
        }

        if !was_balanced {
            break_patterns(slice);
            if limit == 0 {
                heapsort_by(slice, cmp);
                return;
            }

            limit -= 1;
        }

        let likely_sorted = choose_pivot(slice, cmp);
        if was_balanced && was_partitioned && likely_sorted && partial_insertion_sort_by(slice, cmp)
        {
            return;
        }

        // If `pred` is present, every element in `slice` is `>= *pred`. Thus if `slice[0] <= *pred`,
        // `slice[0]` is a minimum duplicate equal to `*pred`; partition all equal elements to the left.
        if let (Some(prev), Some(first)) = (pred, slice.first())
            && cmp(prev, first) != Ordering::Less
        {
            let eq_end = partition_equal(slice, cmp);
            let (_, rem) = slice.split_at_mut(eq_end);
            slice = rem;
            pred = None;
            continue;
        }

        let (pivot_pos, already_part) = partition_right(slice, cmp);
        was_partitioned = already_part;
        let left_len = pivot_pos;
        let right_len = len - pivot_pos - 1;
        let min_side = len / 8;
        was_balanced = left_len >= min_side && right_len >= min_side;

        let (left, rest) = slice.split_at_mut(pivot_pos);
        let (pivot_slot, right) = rest.split_at_mut(1);

        if left.len() <= right.len() {
            pdqsort_recurse(left, pred, limit, cmp);
            slice = right;
            pred = pivot_slot.first();
        } else {
            pdqsort_recurse(right, pivot_slot.first(), limit, cmp);
            slice = left;
        }
    }
}

/// Pattern-Defeating Quicksort (`O(n log n)` worst case, zero heap allocation).
#[inline]
pub fn pdqsort<T: Ord>(slice: &mut [T]) {
    pdqsort_by(slice, T::cmp);
}

/// Pattern-Defeating Quicksort with custom comparator.
pub fn pdqsort_by<T, F>(slice: &mut [T], mut cmp: F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let n = slice.len();
    if n <= 1 {
        return;
    }

    let limit = n.bit_width();
    pdqsort_recurse(slice, None, limit, &mut cmp);
}

/// Pattern-Defeating Quicksort by key extraction function.
#[inline]
pub fn pdqsort_by_key<T, K: Ord, F: FnMut(&T) -> K>(slice: &mut [T], mut key: F) {
    pdqsort_by(slice, |a, b| key(a).cmp(&key(b)));
}

// =============================================================================
// Stable Merge Sort in Caller Arena
// =============================================================================

/// Stable sort backed by a caller-supplied [`Arena`] scratch buffer (zero implicit heap).
#[inline]
pub fn stable_sort_in<'a, T: Ord + Copy + 'a>(
    slice: &mut [T],
    arena: &mut Arena<'a>,
) -> Result<(), AllocError> {
    stable_sort_by_in(slice, arena, T::cmp)
}

/// Stable merge sort using a caller-supplied [`Arena`] (`O(n log n)`, `O(n)` temporary space).
pub fn stable_sort_by_in<'a, T: Copy + 'a, F>(
    slice: &mut [T],
    arena: &mut Arena<'a>,
    mut cmp: F,
) -> Result<(), AllocError>
where
    F: FnMut(&T, &T) -> Ordering,
{
    const RUN: usize = 24;
    let n = slice.len();
    if n <= 1 {
        return Ok(());
    }

    if n <= INSERTION_THRESHOLD {
        insertion_sort_by(slice, &mut cmp);
        return Ok(());
    }

    let Some(&first) = slice.first() else {
        return Ok(());
    };

    let scratch = arena.alloc_copied(n, first)?;

    // Phase 1: insertion sort runs of size `RUN`.
    let mut start = 0usize;
    while start < n {
        let end = (start + RUN).min(n);
        if let Some(sub) = slice.get_mut(start..end) {
            insertion_sort_by(sub, &mut cmp);
        }

        start = end;
    }

    // Phase 2: ping-pong bottom-up merge between `slice` and `scratch`.
    let mut width = RUN;
    let mut src_is_slice = true;
    while width < n {
        if src_is_slice {
            merge_pass(slice, scratch, width, &mut cmp);
        } else {
            merge_pass(scratch, slice, width, &mut cmp);
        }

        src_is_slice = !src_is_slice;
        width = width.saturating_mul(2);
    }

    if !src_is_slice {
        slice.copy_from_slice(scratch);
    }

    Ok(())
}

fn merge_pass<T: Copy, F>(src: &[T], dst: &mut [T], width: usize, cmp: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let n = src.len();
    let mut left = 0usize;
    while left < n {
        let mid = (left + width).min(n);
        let right = (mid + width).min(n);
        let (mut i, mut j, mut k) = (left, mid, left);

        while i < mid && j < right {
            let take_right = match (src.get(j), src.get(i)) {
                (Some(b), Some(a)) => cmp(b, a) == Ordering::Less,
                _ => false,
            };

            if take_right {
                if let (Some(d), Some(&v)) = (dst.get_mut(k), src.get(j)) {
                    *d = v;
                }

                j += 1;
            } else {
                if let (Some(d), Some(&v)) = (dst.get_mut(k), src.get(i)) {
                    *d = v;
                }

                i += 1;
            }

            k += 1;
        }

        if i < mid
            && let (Some(d), Some(s)) = (dst.get_mut(k..k + (mid - i)), src.get(i..mid))
        {
            d.copy_from_slice(s);
            k += mid - i;
        }

        if j < right
            && let (Some(d), Some(s)) = (dst.get_mut(k..k + (right - j)), src.get(j..right))
        {
            d.copy_from_slice(s);
        }

        left = right;
    }
}

// =============================================================================
// 8-bit LSB Radix Sort (with constant-pass skipping)
// =============================================================================

/// 8-bit LSB radix sort for `u32` slices in caller [`Arena`] (skips constant byte passes).
#[allow(clippy::cast_possible_truncation)]
pub fn radix_sort_u32_in(slice: &mut [u32], arena: &mut Arena<'_>) -> Result<(), AllocError> {
    let n = slice.len();
    if n <= 32 {
        pdqsort(slice);
        return Ok(());
    }

    let tmp = arena.alloc_zeroed::<u32>(n)?;
    let mut counts = [[0usize; 256]; 4];
    for &v in slice.iter() {
        for (p, hist) in counts.iter_mut().enumerate() {
            let b = usize::from((v >> (p * 8)) as u8);
            if let Some(h) = hist.get_mut(b) {
                *h += 1;
            }
        }
    }

    let mut in_slice = true;
    for (pass, hist) in counts.iter_mut().enumerate() {
        if hist.contains(&n) {
            continue;
        }

        let mut sum = 0usize;
        for c in hist.iter_mut() {
            let cur = *c;
            *c = sum;
            sum += cur;
        }

        let shift = (pass * 8) as u32;
        if in_slice {
            for &v in slice.iter() {
                let b = usize::from((v >> shift) as u8);
                let pos = hist.get(b).copied().unwrap_or(0);
                if let Some(slot) = tmp.get_mut(pos) {
                    *slot = v;
                }

                if let Some(h) = hist.get_mut(b) {
                    *h = pos + 1;
                }
            }
        } else {
            for &v in tmp.iter() {
                let b = usize::from((v >> shift) as u8);
                let pos = hist.get(b).copied().unwrap_or(0);
                if let Some(slot) = slice.get_mut(pos) {
                    *slot = v;
                }

                if let Some(h) = hist.get_mut(b) {
                    *h = pos + 1;
                }
            }
        }

        in_slice = !in_slice;
    }

    if !in_slice {
        slice.copy_from_slice(tmp);
    }

    Ok(())
}

/// 8-bit LSB radix sort for `u64` slices in caller [`Arena`] (skips constant byte passes).
#[allow(clippy::cast_possible_truncation)]
pub fn radix_sort_u64_in(slice: &mut [u64], arena: &mut Arena<'_>) -> Result<(), AllocError> {
    let n = slice.len();
    if n <= 32 {
        pdqsort(slice);
        return Ok(());
    }

    let tmp = arena.alloc_zeroed::<u64>(n)?;
    let first = slice.first().copied().unwrap_or(0);
    let mut c0 = [0usize; 256];
    let mut c1 = [0usize; 256];
    let mut c2 = [0usize; 256];
    let mut c3 = [0usize; 256];
    let mut c4 = [0usize; 256];
    let mut c5 = [0usize; 256];
    let mut c6 = [0usize; 256];
    let mut c7 = [0usize; 256];

    for &v in slice.iter() {
        let bytes = v.to_le_bytes();
        if let Some(h) = c0.get_mut(usize::from(bytes[0])) {
            *h += 1;
        }

        if let Some(h) = c1.get_mut(usize::from(bytes[1])) {
            *h += 1;
        }

        if let Some(h) = c2.get_mut(usize::from(bytes[2])) {
            *h += 1;
        }

        if let Some(h) = c3.get_mut(usize::from(bytes[3])) {
            *h += 1;
        }

        if let Some(h) = c4.get_mut(usize::from(bytes[4])) {
            *h += 1;
        }

        if let Some(h) = c5.get_mut(usize::from(bytes[5])) {
            *h += 1;
        }

        if let Some(h) = c6.get_mut(usize::from(bytes[6])) {
            *h += 1;
        }

        if let Some(h) = c7.get_mut(usize::from(bytes[7])) {
            *h += 1;
        }
    }

    let first_bytes = first.to_le_bytes();
    let mut counts: [&mut [usize; 256]; 8] = [
        &mut c0, &mut c1, &mut c2, &mut c3, &mut c4, &mut c5, &mut c6, &mut c7,
    ];

    let mut in_slice = true;
    for (pass, hist) in counts.iter_mut().enumerate() {
        let fb = usize::from(first_bytes.get(pass).copied().unwrap_or(0));
        if hist.get(fb).copied() == Some(n) {
            continue;
        }

        let mut sum = 0usize;
        for c in hist.iter_mut() {
            let cur = *c;
            *c = sum;
            sum += cur;
        }

        let shift = (pass * 8) as u32;
        if in_slice {
            for &v in slice.iter() {
                let b = usize::from((v >> shift) as u8);
                if let Some(h) = hist.get_mut(b) {
                    let pos = *h;
                    *h = pos + 1;
                    if let Some(slot) = tmp.get_mut(pos) {
                        *slot = v;
                    }
                }
            }
        } else {
            for &v in tmp.iter() {
                let b = usize::from((v >> shift) as u8);
                if let Some(h) = hist.get_mut(b) {
                    let pos = *h;
                    *h = pos + 1;
                    if let Some(slot) = slice.get_mut(pos) {
                        *slot = v;
                    }
                }
            }
        }

        in_slice = !in_slice;
    }

    if !in_slice {
        slice.copy_from_slice(tmp);
    }

    Ok(())
}

/// Stable 8-bit LSB radix sort for arbitrary `Copy` items keyed by a `u64` extractor.
#[allow(clippy::cast_possible_truncation)]
pub fn radix_sort_by_key_u64_in<'a, T: Copy + 'a, F>(
    slice: &mut [T],
    arena: &mut Arena<'a>,
    mut key: F,
) -> Result<(), AllocError>
where
    F: FnMut(&T) -> u64,
{
    let n = slice.len();
    if n <= 32 {
        return stable_sort_by_in(slice, arena, |a, b| key(a).cmp(&key(b)));
    }

    let Some(&first) = slice.first() else {
        return Ok(());
    };

    let tmp = arena.alloc_copied(n, first)?;
    let mut counts = [[0usize; 256]; 8];
    for item in slice.iter() {
        let k = key(item);
        for (p, hist) in counts.iter_mut().enumerate() {
            let b = usize::from((k >> (p * 8)) as u8);
            if let Some(h) = hist.get_mut(b) {
                *h += 1;
            }
        }
    }

    let mut in_slice = true;
    for (pass, hist) in counts.iter_mut().enumerate() {
        if hist.contains(&n) {
            continue;
        }

        let mut sum = 0usize;
        for c in hist.iter_mut() {
            let cur = *c;
            *c = sum;
            sum += cur;
        }

        let shift = (pass * 8) as u32;
        if in_slice {
            for item in slice.iter() {
                let b = usize::from((key(item) >> shift) as u8);
                let pos = hist.get(b).copied().unwrap_or(0);
                if let Some(slot) = tmp.get_mut(pos) {
                    *slot = *item;
                }

                if let Some(h) = hist.get_mut(b) {
                    *h = pos + 1;
                }
            }
        } else {
            for item in tmp.iter() {
                let b = usize::from((key(item) >> shift) as u8);
                let pos = hist.get(b).copied().unwrap_or(0);
                if let Some(slot) = slice.get_mut(pos) {
                    *slot = *item;
                }

                if let Some(h) = hist.get_mut(b) {
                    *h = pos + 1;
                }
            }
        }

        in_slice = !in_slice;
    }

    if !in_slice {
        slice.copy_from_slice(tmp);
    }

    Ok(())
}

// =============================================================================
// Introselect (Quickselect with worst-case O(n log n) fallback)
// =============================================================================

/// Partitions `slice` so `slice[nth]` holds the element that would be at index `nth` if sorted,
/// all elements before it are `<= slice[nth]`, and all after it are `>= slice[nth]`.
#[inline]
pub fn quickselect<T: Ord>(slice: &mut [T], nth: usize) -> Option<&mut T> {
    quickselect_by(slice, nth, T::cmp)
}

/// Introselect with custom comparator. Returns `None` if `nth >= slice.len()`.
pub fn quickselect_by<T, F>(slice: &mut [T], mut nth: usize, mut cmp: F) -> Option<&mut T>
where
    F: FnMut(&T, &T) -> Ordering,
{
    if nth >= slice.len() {
        return None;
    }

    let orig_nth = nth;
    let mut sub = &mut *slice;
    let mut limit = sub.len().bit_width().saturating_mul(2);

    while sub.len() > INSERTION_THRESHOLD {
        if limit == 0 {
            heapsort_by(sub, &mut cmp);
            break;
        }

        limit -= 1;

        let mid = sub.len() / 2;
        let last = sub.len() - 1;
        sort3(sub, 0, mid, last, &mut cmp);
        sub.swap(0, mid);

        let (pivot_pos, _) = partition_right(sub, &mut cmp);
        match nth.cmp(&pivot_pos) {
            Ordering::Equal => break,
            Ordering::Less => {
                let (left, _) = sub.split_at_mut(pivot_pos);
                sub = left;
            }
            Ordering::Greater => {
                let (_, right) = sub.split_at_mut(pivot_pos + 1);
                sub = right;
                nth -= pivot_pos + 1;
            }
        }
    }

    if sub.len() <= INSERTION_THRESHOLD {
        insertion_sort_by(sub, &mut cmp);
    }

    slice.get_mut(orig_nth)
}

// =============================================================================
// Deterministic Kahn's Topological Sort
// =============================================================================

/// Error returned by [`topo_sort_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopoError {
    /// Arena lacked space for temporary in-degree/queue buffers.
    Alloc(AllocError),

    /// `offsets` length did not match `node_count + 1` or contained invalid CSR offsets/targets.
    InvalidGraph,

    /// Caller output slice has fewer than `node_count` slots.
    OutputTooSmall,

    /// Directed graph contains at least one cycle.
    Cycle,
}

impl From<AllocError> for TopoError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl fmt::Display for TopoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alloc(e) => write!(f, "arena exhausted during topological sort: {e}"),
            Self::InvalidGraph => f.write_str("invalid CSR graph offsets or edge target"),
            Self::OutputTooSmall => f.write_str("output slice too small for topological sort"),
            Self::Cycle => f.write_str("directed graph contains a cycle"),
        }
    }
}

impl core::error::Error for TopoError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            Self::InvalidGraph | Self::OutputTooSmall | Self::Cycle => None,
        }
    }
}

/// Deterministic Kahn's topological sort over a CSR directed graph (`offsets.len() == n + 1`).
///
/// Writes a valid topological ordering of node indices `0..n` into `out` (returns `InvalidGraph`
/// if `out.len() != n`). When multiple nodes have zero in-degree, emits them in deterministic
/// ascending FIFO discovery order.
pub fn topo_sort_in(
    offsets: &[u32],
    edges: &[u32],
    out: &mut [u32],
    arena: &mut Arena<'_>,
) -> Result<(), TopoError> {
    if offsets.is_empty() {
        return if out.is_empty() {
            Ok(())
        } else {
            Err(TopoError::InvalidGraph)
        };
    }

    let n = offsets.len() - 1;
    if out.len() != n {
        return Err(TopoError::InvalidGraph);
    }

    let last_off = offsets.last().copied().unwrap_or(0) as usize;
    if last_off > edges.len() {
        return Err(TopoError::InvalidGraph);
    }

    // Validate monotone CSR offsets and compute in-degrees in a checkpointed scratch scope.
    let mut sc = arena.checkpoint();
    let in_deg = sc.alloc_zeroed::<u32>(n)?;
    let queue = sc.alloc_zeroed::<u32>(n)?;

    let mut prev = 0u32;
    for &off in offsets {
        if off < prev || (off as usize) > edges.len() {
            return Err(TopoError::InvalidGraph);
        }

        prev = off;
    }

    let first_off = offsets.first().copied().unwrap_or(0) as usize;
    let active_edges = edges.get(first_off..last_off).unwrap_or(&[]);
    for &dst in active_edges {
        let Some(slot) = in_deg.get_mut(dst as usize) else {
            return Err(TopoError::InvalidGraph);
        };

        *slot = slot.checked_add(1).ok_or(TopoError::InvalidGraph)?;
    }

    let mut q_head = 0usize;
    let mut q_tail = 0usize;
    for (u, &deg) in in_deg.iter().enumerate() {
        if deg == 0 {
            if let Some(slot) = queue.get_mut(q_tail) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = u as u32;
                }
            }

            q_tail += 1;
        }
    }

    let mut emitted = 0usize;
    while q_head < q_tail {
        let u = queue.get(q_head).copied().unwrap_or(0);
        q_head += 1;
        if let Some(slot) = out.get_mut(emitted) {
            *slot = u;
        }

        emitted += 1;

        let u_idx = u as usize;
        let start = offsets.get(u_idx).copied().unwrap_or(0) as usize;
        let end = offsets.get(u_idx + 1).copied().unwrap_or(0) as usize;
        let neighbors = edges.get(start..end).unwrap_or(&[]);

        for &v in neighbors {
            if let Some(deg) = in_deg.get_mut(v as usize) {
                invariant!(*deg > 0);
                *deg -= 1;
                if *deg == 0 {
                    if let Some(slot) = queue.get_mut(q_tail) {
                        *slot = v;
                    }

                    q_tail += 1;
                }
            }
        }
    }

    if emitted != n {
        return Err(TopoError::Cycle);
    }

    invariant!(q_tail == n && q_head == n);
    Ok(())
}
