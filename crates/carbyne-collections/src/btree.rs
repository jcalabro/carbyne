//! Cache-friendly fixed-capacity [`BTreeMap`] and [`BTreeSet`] backed by a flat `Arena`-carved
//! pool of 32-bit index nodes (`#![forbid(unsafe_code)]`).
//!
//! Uses order `B = 6` (`5..=11` keys, `<= 12` children per node), iterative top-down splitting
//! and merging (zero recursion, zero `Clone` requirement on `K`/`V`), and `InlineVec` node
//! storage for compact cache-line density.

use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;
use core::iter::FusedIterator;
use core::ops::{Bound, RangeBounds};

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::{FixedVec, FullError, InlineVec};

const B: usize = 6;
const MIN_KEYS: usize = B - 1; // 5
const MAX_KEYS: usize = 2 * B - 1; // 11
const MAX_CHILDREN: usize = 2 * B; // 12
const NONE_NODE: u32 = u32::MAX;
const MAX_HEIGHT: usize = 16; // >= 6^16 > 2.8e12 entries

struct BTreeNode<K, V> {
    keys: InlineVec<K, MAX_KEYS>,
    vals: InlineVec<V, MAX_KEYS>,
    children: [u32; MAX_CHILDREN],
    is_leaf: bool,
}

const _: () = assert!(size_of::<BTreeNode<u64, u64>>() <= 256);

impl<K, V> BTreeNode<K, V> {
    #[inline]
    const fn new(is_leaf: bool) -> Self {
        Self {
            keys: InlineVec::new(),
            vals: InlineVec::new(),
            children: [NONE_NODE; MAX_CHILDREN],
            is_leaf,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    const fn is_full(&self) -> bool {
        self.keys.len() == MAX_KEYS
    }

    #[inline]
    fn search<Q>(&self, key: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        // Branchless linear count over <= 11 sorted keys eliminates branch mispredictions.
        let slice = self.keys.as_slice();
        let mut idx = 0usize;
        for k in slice {
            idx += usize::from(k.borrow() < key);
        }

        if let Some(k) = slice.get(idx)
            && k.borrow() == key
        {
            Ok(idx)
        } else {
            Err(idx)
        }
    }

    #[inline]
    fn insert_child(&mut self, pos: usize, child: u32, child_count: usize) {
        invariant!(pos <= child_count && child_count < MAX_CHILDREN);
        let mut i = child_count;
        while i > pos {
            if let Some(&prev) = self.children.get(i - 1)
                && let Some(slot) = self.children.get_mut(i)
            {
                *slot = prev;
            }

            i -= 1;
        }

        if let Some(slot) = self.children.get_mut(pos) {
            *slot = child;
        }
    }

    #[inline]
    fn remove_child(&mut self, pos: usize, child_count: usize) -> u32 {
        invariant!(pos < child_count && child_count <= MAX_CHILDREN);
        let removed = self.children.get(pos).copied().unwrap_or(NONE_NODE);
        let mut i = pos;

        while i + 1 < child_count {
            if let Some(&next) = self.children.get(i + 1)
                && let Some(slot) = self.children.get_mut(i)
            {
                *slot = next;
            }

            i += 1;
        }

        if let Some(slot) = self.children.get_mut(child_count - 1) {
            *slot = NONE_NODE;
        }

        removed
    }
}

/// Fixed-capacity ordered map carved from an [`Arena`] using 32-bit indexed B-tree nodes.
pub struct BTreeMap<'a, K, V> {
    nodes: FixedVec<'a, BTreeNode<K, V>>,
    root: u32,
    free_head: u32,
    len: usize,
    capacity: usize,
}

impl<K, V> fmt::Debug for BTreeMap<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BTreeMap")
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl<'a, K, V> BTreeMap<'a, K, V> {
    /// Carves a [`BTreeMap`] with capacity for up to `capacity` entries.
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize) -> Result<Self, AllocError> {
        let max_nodes = if capacity == 0 {
            0
        } else {
            let n = (capacity / MIN_KEYS)
                .checked_add(4)
                .ok_or(AllocError::LayoutOverflow)?;
            if n >= NONE_NODE as usize {
                return Err(AllocError::LayoutOverflow);
            }

            n
        };

        let nodes = FixedVec::new_in(arena, max_nodes)?;
        Ok(Self {
            nodes,
            root: NONE_NODE,
            free_head: NONE_NODE,
            len: 0,
            capacity,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == self.capacity
    }

    /// Removes all entries and resets the internal node pool.
    #[inline]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.root = NONE_NODE;
        self.free_head = NONE_NODE;
        self.len = 0;
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn alloc_node(&mut self, is_leaf: bool) -> u32 {
        if self.free_head != NONE_NODE {
            let idx = self.free_head;
            if let Some(node) = self.nodes.as_mut_slice().get_mut(idx as usize) {
                self.free_head = node.children.first().copied().unwrap_or(NONE_NODE);
                node.keys.clear();
                node.vals.clear();
                node.children = [NONE_NODE; MAX_CHILDREN];
                node.is_leaf = is_leaf;
                return idx;
            }
        }

        let idx = self.nodes.len() as u32;
        let pushed = self.nodes.try_push(BTreeNode::new(is_leaf)).is_ok();
        invariant!(pushed);
        idx
    }

    #[inline]
    fn free_node(&mut self, idx: u32) {
        if let Some(node) = self.nodes.as_mut_slice().get_mut(idx as usize) {
            node.keys.clear();
            node.vals.clear();
            node.children = [NONE_NODE; MAX_CHILDREN];
            if let Some(slot) = node.children.first_mut() {
                *slot = self.free_head;
            }

            self.free_head = idx;
        }
    }

    /// Borrows the smallest `(K, V)` entry.
    #[must_use]
    pub fn first_key_value(&self) -> Option<(&K, &V)> {
        let mut cur = self.root;
        if cur == NONE_NODE {
            return None;
        }

        loop {
            let node = self.nodes.as_slice().get(cur as usize)?;
            if node.is_leaf {
                return Some((node.keys.first()?, node.vals.first()?));
            }

            cur = *node.children.first()?;
        }
    }

    /// Borrows the largest `(K, V)` entry.
    #[must_use]
    pub fn last_key_value(&self) -> Option<(&K, &V)> {
        let mut cur = self.root;
        if cur == NONE_NODE {
            return None;
        }

        loop {
            let node = self.nodes.as_slice().get(cur as usize)?;
            if node.is_leaf {
                return Some((node.keys.last()?, node.vals.last()?));
            }

            cur = *node.children.get(node.len())?;
        }
    }

    /// Iterates over `(&K, &V)` in ascending key order.
    #[must_use]
    pub fn iter(&self) -> BTreeMapIter<'_, K, V> {
        let mut it = BTreeMapIter {
            nodes: self.nodes.as_slice(),
            stack: [(NONE_NODE, 0); MAX_HEIGHT],
            depth: 0,
            remaining: self.len,
        };

        it.descend_left(self.root);
        it
    }

    /// Iterates over `(&K, &V)` in descending key order.
    #[must_use]
    pub fn iter_rev(&self) -> BTreeMapRevIter<'_, K, V> {
        let mut it = BTreeMapRevIter {
            nodes: self.nodes.as_slice(),
            stack: [(NONE_NODE, 0); MAX_HEIGHT],
            depth: 0,
            remaining: self.len,
        };

        it.descend_right(self.root);
        it
    }
}

impl<K: Ord, V> BTreeMap<'_, K, V> {
    /// Returns `true` if `key` is present.
    #[must_use]
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.get(key).is_some()
    }

    /// Borrows the value associated with `key`.
    #[must_use]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let mut cur = self.root;
        while cur != NONE_NODE {
            let node = self.nodes.as_slice().get(cur as usize)?;
            match node.search(key) {
                Ok(idx) => return node.vals.as_slice().get(idx),
                Err(idx) => {
                    if node.is_leaf {
                        return None;
                    }

                    cur = *node.children.get(idx)?;
                }
            }
        }

        None
    }

    /// Mutably borrows the value associated with `key`.
    #[must_use]
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let mut cur = self.root;
        while cur != NONE_NODE {
            let (found, next_child) = {
                let node = self.nodes.as_slice().get(cur as usize)?;
                match node.search(key) {
                    Ok(idx) => (Some(idx), NONE_NODE),
                    Err(idx) => {
                        if node.is_leaf {
                            return None;
                        }

                        (None, *node.children.get(idx)?)
                    }
                }
            };

            if let Some(idx) = found {
                return self
                    .nodes
                    .as_mut_slice()
                    .get_mut(cur as usize)
                    .and_then(|n| n.vals.as_mut_slice().get_mut(idx));
            }

            cur = next_child;
        }

        None
    }

    /// Returns the first `(&K, &V)` with key `>= target`.
    #[must_use]
    pub fn lower_bound<Q>(&self, target: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let mut cur = self.root;
        let mut best: Option<(u32, usize)> = None;
        while cur != NONE_NODE {
            let node = self.nodes.as_slice().get(cur as usize)?;
            match node.search(target) {
                Ok(idx) => {
                    return Some((
                        node.keys.as_slice().get(idx)?,
                        node.vals.as_slice().get(idx)?,
                    ));
                }
                Err(idx) => {
                    if idx < node.len() {
                        best = Some((cur, idx));
                    }

                    if node.is_leaf {
                        break;
                    }

                    cur = *node.children.get(idx)?;
                }
            }
        }

        let (n_idx, k_idx) = best?;
        let node = self.nodes.as_slice().get(n_idx as usize)?;
        Some((
            node.keys.as_slice().get(k_idx)?,
            node.vals.as_slice().get(k_idx)?,
        ))
    }

    /// Returns the first `(&K, &V)` with key `> target`.
    #[must_use]
    pub fn upper_bound<Q>(&self, target: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let mut cur = self.root;
        let mut best: Option<(u32, usize)> = None;
        while cur != NONE_NODE {
            let node = self.nodes.as_slice().get(cur as usize)?;
            let idx = match node.search(target) {
                Ok(i) => i + 1,
                Err(i) => i,
            };

            if idx < node.len() {
                best = Some((cur, idx));
            }

            if node.is_leaf {
                break;
            }

            cur = *node.children.get(idx)?;
        }

        let (n_idx, k_idx) = best?;
        let node = self.nodes.as_slice().get(n_idx as usize)?;
        Some((
            node.keys.as_slice().get(k_idx)?,
            node.vals.as_slice().get(k_idx)?,
        ))
    }

    /// Splits full child `parent.children[ci]` (`MAX_KEYS == 11` keys) into two `MIN_KEYS` (`5`)
    /// nodes and promotes its median key into `parent` at `ci`.
    fn split_child(&mut self, parent_idx: u32, ci: usize) {
        let child_idx = self
            .nodes
            .as_slice()
            .get(parent_idx as usize)
            .and_then(|p| p.children.get(ci).copied())
            .unwrap_or(NONE_NODE);
        let child_is_leaf = self
            .nodes
            .as_slice()
            .get(child_idx as usize)
            .is_some_and(|c| c.is_leaf);
        let right_idx = self.alloc_node(child_is_leaf);

        let mut right_keys: InlineVec<K, MAX_KEYS> = InlineVec::new();
        let mut right_vals: InlineVec<V, MAX_KEYS> = InlineVec::new();
        let mut right_children = [NONE_NODE; MAX_CHILDREN];

        let (med_k, med_v) = {
            let Some(child) = self.nodes.as_mut_slice().get_mut(child_idx as usize) else {
                invariant!(false);
                loop {
                    core::hint::spin_loop();
                }
            };

            invariant!(child.len() == MAX_KEYS);
            // Pop upper `MIN_KEYS` entries in reverse, then reverse into `right_keys`/`right_vals`.
            for _ in 0..MIN_KEYS {
                if let (Some(k), Some(v)) = (child.keys.pop(), child.vals.pop()) {
                    let _ = right_keys.try_push(k);
                    let _ = right_vals.try_push(v);
                }
            }

            right_keys.as_mut_slice().reverse();
            right_vals.as_mut_slice().reverse();

            let (Some(mk), Some(mv)) = (child.keys.pop(), child.vals.pop()) else {
                invariant!(false);
                loop {
                    core::hint::spin_loop();
                }
            };

            if !child_is_leaf {
                for i in 0..B {
                    if let Some(src) = child.children.get_mut(B + i) {
                        if let Some(dst) = right_children.get_mut(i) {
                            *dst = *src;
                        }

                        *src = NONE_NODE;
                    }
                }
            }

            invariant!(child.len() == MIN_KEYS);
            (mk, mv)
        };

        if let Some(right) = self.nodes.as_mut_slice().get_mut(right_idx as usize) {
            right.keys = right_keys;
            right.vals = right_vals;
            right.children = right_children;
        }

        if let Some(parent) = self.nodes.as_mut_slice().get_mut(parent_idx as usize) {
            let old_children = parent.len() + 1;
            let _ = parent.keys.try_insert(ci, med_k);
            let _ = parent.vals.try_insert(ci, med_v);
            parent.insert_child(ci + 1, right_idx, old_children);
        }
    }

    /// Inserts `(key, value)`, replacing and returning the previous value if `key` exists.
    #[allow(clippy::too_many_lines)]
    pub fn insert(&mut self, key: K, value: V) -> Result<Option<V>, FullError<(K, V)>> {
        if self.capacity == 0 {
            return Err(FullError((key, value)));
        }

        if self.len == self.capacity {
            if let Some(existing) = self.get_mut(&key) {
                return Ok(Some(core::mem::replace(existing, value)));
            }

            return Err(FullError((key, value)));
        }

        if self.root == NONE_NODE {
            let root = self.alloc_node(true);
            if let Some(n) = self.nodes.as_mut_slice().get_mut(root as usize) {
                let _ = n.keys.try_push(key);
                let _ = n.vals.try_push(value);
            }

            self.root = root;
            self.len = 1;
            return Ok(None);
        }

        let root_full = self
            .nodes
            .as_slice()
            .get(self.root as usize)
            .is_some_and(BTreeNode::is_full);
        if root_full {
            let old_root = self.root;
            let new_root = self.alloc_node(false);
            if let Some(nr) = self.nodes.as_mut_slice().get_mut(new_root as usize)
                && let Some(c0) = nr.children.first_mut()
            {
                *c0 = old_root;
            }

            self.root = new_root;
            self.split_child(new_root, 0);
        }

        let mut cur = self.root;
        loop {
            let (is_leaf, search_res, child_idx) = {
                let Some(node) = self.nodes.as_slice().get(cur as usize) else {
                    invariant!(false);
                    return Err(FullError((key, value)));
                };

                let sr = node.search(&key);
                let ci = match sr {
                    Ok(_) => NONE_NODE,
                    Err(i) => {
                        if node.is_leaf {
                            NONE_NODE
                        } else {
                            node.children.get(i).copied().unwrap_or(NONE_NODE)
                        }
                    }
                };

                (node.is_leaf, sr, ci)
            };

            match search_res {
                Ok(idx) => {
                    if let Some(node) = self.nodes.as_mut_slice().get_mut(cur as usize)
                        && let Some(v_slot) = node.vals.as_mut_slice().get_mut(idx)
                    {
                        return Ok(Some(core::mem::replace(v_slot, value)));
                    }

                    invariant!(false);
                    return Err(FullError((key, value)));
                }
                Err(mut idx) => {
                    if is_leaf {
                        if let Some(node) = self.nodes.as_mut_slice().get_mut(cur as usize) {
                            let _ = node.keys.try_insert(idx, key);
                            let _ = node.vals.try_insert(idx, value);
                        }

                        self.len += 1;
                        invariant!(self.len <= self.capacity);
                        return Ok(None);
                    }

                    let child_full = self
                        .nodes
                        .as_slice()
                        .get(child_idx as usize)
                        .is_some_and(BTreeNode::is_full);
                    if child_full {
                        self.split_child(cur, idx);
                        let cmp = self
                            .nodes
                            .as_slice()
                            .get(cur as usize)
                            .and_then(|n| n.keys.as_slice().get(idx))
                            .map(|k| key.cmp(k));
                        match cmp {
                            Some(Ordering::Equal) => {
                                if let Some(node) = self.nodes.as_mut_slice().get_mut(cur as usize)
                                    && let Some(v_slot) = node.vals.as_mut_slice().get_mut(idx)
                                {
                                    return Ok(Some(core::mem::replace(v_slot, value)));
                                }
                            }
                            Some(Ordering::Greater) => {
                                idx += 1;
                            }
                            _ => {}
                        }
                    }

                    cur = self
                        .nodes
                        .as_slice()
                        .get(cur as usize)
                        .and_then(|n| n.children.get(idx).copied())
                        .unwrap_or(NONE_NODE);
                }
            }
        }
    }

    /// Merges `parent.children[ci]`, `parent[ci]`, and `parent.children[ci + 1]` into the left
    /// child, recycling the right child. Collapses the root if `parent` becomes empty.
    fn merge_children(&mut self, parent_idx: u32, ci: usize) -> u32 {
        let (left_idx, right_idx, sep_k, sep_v, parent_empty) = {
            let Some(p) = self.nodes.as_mut_slice().get_mut(parent_idx as usize) else {
                invariant!(false);
                loop {
                    core::hint::spin_loop();
                }
            };

            let old_children = p.len() + 1;
            let left = p.children.get(ci).copied().unwrap_or(NONE_NODE);
            let right = p.remove_child(ci + 1, old_children);

            let (Some(sk), Some(sv)) = (p.keys.remove(ci), p.vals.remove(ci)) else {
                invariant!(false);
                loop {
                    core::hint::spin_loop();
                }
            };

            (left, right, sk, sv, p.keys.is_empty())
        };

        let mut r_keys: InlineVec<K, MAX_KEYS> = InlineVec::new();
        let mut r_vals: InlineVec<V, MAX_KEYS> = InlineVec::new();
        let (r_children, r_child_count, r_leaf) = {
            let Some(r) = self.nodes.as_mut_slice().get_mut(right_idx as usize) else {
                invariant!(false);
                loop {
                    core::hint::spin_loop();
                }
            };

            let leaf = r.is_leaf;
            let count = r.len() + 1;
            core::mem::swap(&mut r_keys, &mut r.keys);
            core::mem::swap(&mut r_vals, &mut r.vals);
            (r.children, count, leaf)
        };

        self.free_node(right_idx);

        if let Some(left) = self.nodes.as_mut_slice().get_mut(left_idx as usize) {
            let old_left_children = left.len() + 1;
            let _ = left.keys.try_push(sep_k);
            let _ = left.vals.try_push(sep_v);

            for (k, v) in r_keys.into_iter().zip(r_vals) {
                let _ = left.keys.try_push(k);
                let _ = left.vals.try_push(v);
            }

            if !r_leaf {
                for i in 0..r_child_count {
                    if let Some(&rc) = r_children.get(i)
                        && let Some(dst) = left.children.get_mut(old_left_children + i)
                    {
                        *dst = rc;
                    }
                }
            }

            invariant!(left.len() <= MAX_KEYS);
        }

        if parent_empty && parent_idx == self.root {
            self.root = left_idx;
            self.free_node(parent_idx);
        }

        left_idx
    }

    /// Ensures child `parent.children[ci]` has at least `MIN_KEYS + 1` keys by borrowing from a
    /// sibling or merging. Returns the node index to descend into.
    #[allow(clippy::too_many_lines)]
    fn ensure_child_above_min(&mut self, parent_idx: u32, ci: usize) -> u32 {
        let (child_idx, left_sib, right_sib, parent_len) = {
            let Some(p) = self.nodes.as_slice().get(parent_idx as usize) else {
                invariant!(false);
                return NONE_NODE;
            };

            let c = p.children.get(ci).copied().unwrap_or(NONE_NODE);
            let l = if ci > 0 {
                p.children.get(ci - 1).copied().unwrap_or(NONE_NODE)
            } else {
                NONE_NODE
            };

            let r = if ci < p.len() {
                p.children.get(ci + 1).copied().unwrap_or(NONE_NODE)
            } else {
                NONE_NODE
            };

            (c, l, r, p.len())
        };

        let child_len = self
            .nodes
            .as_slice()
            .get(child_idx as usize)
            .map_or(0, BTreeNode::len);
        if child_len > MIN_KEYS {
            return child_idx;
        }

        // 1. Borrow from left sibling if it has > MIN_KEYS.
        if left_sib != NONE_NODE
            && self
                .nodes
                .as_slice()
                .get(left_sib as usize)
                .is_some_and(|l| l.len() > MIN_KEYS)
        {
            let (borrowed_k, borrowed_v, borrowed_child, is_leaf) = {
                let Some(l) = self.nodes.as_mut_slice().get_mut(left_sib as usize) else {
                    invariant!(false);
                    return child_idx;
                };

                let old_c = l.len() + 1;
                let bc = if l.is_leaf {
                    NONE_NODE
                } else {
                    l.remove_child(old_c - 1, old_c)
                };

                let (Some(k), Some(v)) = (l.keys.pop(), l.vals.pop()) else {
                    invariant!(false);
                    return child_idx;
                };

                (k, v, bc, l.is_leaf)
            };

            let (down_k, down_v) = {
                let Some(p) = self.nodes.as_mut_slice().get_mut(parent_idx as usize) else {
                    invariant!(false);
                    return child_idx;
                };

                let (Some(pk), Some(pv)) = (
                    p.keys.as_mut_slice().get_mut(ci - 1),
                    p.vals.as_mut_slice().get_mut(ci - 1),
                ) else {
                    invariant!(false);
                    return child_idx;
                };

                (
                    core::mem::replace(pk, borrowed_k),
                    core::mem::replace(pv, borrowed_v),
                )
            };

            if let Some(c) = self.nodes.as_mut_slice().get_mut(child_idx as usize) {
                let old_c = c.len() + 1;
                let _ = c.keys.try_insert(0, down_k);
                let _ = c.vals.try_insert(0, down_v);
                if !is_leaf {
                    c.insert_child(0, borrowed_child, old_c);
                }
            }

            return child_idx;
        }

        // 2. Borrow from right sibling if it has > MIN_KEYS.
        if right_sib != NONE_NODE
            && self
                .nodes
                .as_slice()
                .get(right_sib as usize)
                .is_some_and(|r| r.len() > MIN_KEYS)
        {
            let (borrowed_k, borrowed_v, borrowed_child, is_leaf) = {
                let Some(r) = self.nodes.as_mut_slice().get_mut(right_sib as usize) else {
                    invariant!(false);
                    return child_idx;
                };

                let old_c = r.len() + 1;
                let bc = if r.is_leaf {
                    NONE_NODE
                } else {
                    r.remove_child(0, old_c)
                };

                let (Some(k), Some(v)) = (r.keys.remove(0), r.vals.remove(0)) else {
                    invariant!(false);
                    return child_idx;
                };

                (k, v, bc, r.is_leaf)
            };

            let (down_k, down_v) = {
                let Some(p) = self.nodes.as_mut_slice().get_mut(parent_idx as usize) else {
                    invariant!(false);
                    return child_idx;
                };

                let (Some(pk), Some(pv)) = (
                    p.keys.as_mut_slice().get_mut(ci),
                    p.vals.as_mut_slice().get_mut(ci),
                ) else {
                    invariant!(false);
                    return child_idx;
                };

                (
                    core::mem::replace(pk, borrowed_k),
                    core::mem::replace(pv, borrowed_v),
                )
            };

            if let Some(c) = self.nodes.as_mut_slice().get_mut(child_idx as usize) {
                let new_child_pos = c.len() + 1;
                let _ = c.keys.try_push(down_k);
                let _ = c.vals.try_push(down_v);
                if !is_leaf && let Some(slot) = c.children.get_mut(new_child_pos) {
                    *slot = borrowed_child;
                }
            }

            return child_idx;
        }

        // 3. Merge with a sibling.
        if ci < parent_len {
            self.merge_children(parent_idx, ci)
        } else {
            self.merge_children(parent_idx, ci - 1)
        }
    }

    /// Removes and returns the minimum `(K, V)` entry from the subtree rooted at `sub_root`,
    /// assuming `sub_root` has `> MIN_KEYS` keys (or is the tree root).
    fn remove_min_from(&mut self, mut cur: u32) -> Option<(K, V)> {
        loop {
            let is_leaf = self.nodes.as_slice().get(cur as usize)?.is_leaf;
            if is_leaf {
                let node = self.nodes.as_mut_slice().get_mut(cur as usize)?;
                let k = node.keys.remove(0)?;
                let v = node.vals.remove(0)?;

                if node.keys.is_empty() && cur == self.root {
                    self.root = NONE_NODE;
                    self.free_node(cur);
                }

                return Some((k, v));
            }

            cur = self.ensure_child_above_min(cur, 0);
        }
    }

    /// Removes and returns the maximum `(K, V)` entry from the subtree rooted at `sub_root`,
    /// assuming `sub_root` has `> MIN_KEYS` keys (or is the tree root).
    fn remove_max_from(&mut self, mut cur: u32) -> Option<(K, V)> {
        loop {
            let (is_leaf, last_ci) = {
                let node = self.nodes.as_slice().get(cur as usize)?;
                (node.is_leaf, node.len())
            };

            if is_leaf {
                let node = self.nodes.as_mut_slice().get_mut(cur as usize)?;
                let k = node.keys.pop()?;
                let v = node.vals.pop()?;

                if node.keys.is_empty() && cur == self.root {
                    self.root = NONE_NODE;
                    self.free_node(cur);
                }

                return Some((k, v));
            }

            cur = self.ensure_child_above_min(cur, last_ci);
        }
    }

    /// Removes and returns the smallest `(K, V)` entry.
    pub fn pop_first(&mut self) -> Option<(K, V)> {
        if self.root == NONE_NODE {
            return None;
        }

        let pair = self.remove_min_from(self.root)?;
        self.len -= 1;
        Some(pair)
    }

    /// Removes and returns the largest `(K, V)` entry.
    pub fn pop_last(&mut self) -> Option<(K, V)> {
        if self.root == NONE_NODE {
            return None;
        }

        let pair = self.remove_max_from(self.root)?;
        self.len -= 1;
        Some(pair)
    }

    /// Removes `key`, returning its value if present.
    #[inline]
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.remove_entry(key).map(|(_, v)| v)
    }

    /// Removes `key`, returning `(K, V)` if present.
    pub fn remove_entry<Q>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        if self.root == NONE_NODE {
            return None;
        }

        let mut cur = self.root;
        loop {
            let (is_leaf, search_res) = {
                let node = self.nodes.as_slice().get(cur as usize)?;
                (node.is_leaf, node.search(key))
            };

            match search_res {
                Ok(idx) => {
                    if is_leaf {
                        let node = self.nodes.as_mut_slice().get_mut(cur as usize)?;
                        let k = node.keys.remove(idx)?;
                        let v = node.vals.remove(idx)?;

                        if node.keys.is_empty() && cur == self.root {
                            self.root = NONE_NODE;
                            self.free_node(cur);
                        }

                        self.len -= 1;
                        return Some((k, v));
                    }

                    // Internal node hit: borrow predecessor from left child, successor from right,
                    // or merge both children and continue deleting down the merged node.
                    let (left_idx, right_idx) = {
                        let node = self.nodes.as_slice().get(cur as usize)?;
                        (*node.children.get(idx)?, *node.children.get(idx + 1)?)
                    };

                    let left_len = self
                        .nodes
                        .as_slice()
                        .get(left_idx as usize)
                        .map_or(0, BTreeNode::len);
                    if left_len > MIN_KEYS {
                        let (pk, pv) = self.remove_max_from(left_idx)?;
                        let node = self.nodes.as_mut_slice().get_mut(cur as usize)?;
                        let old_k = core::mem::replace(node.keys.as_mut_slice().get_mut(idx)?, pk);
                        let old_v = core::mem::replace(node.vals.as_mut_slice().get_mut(idx)?, pv);
                        self.len -= 1;
                        return Some((old_k, old_v));
                    }

                    let right_len = self
                        .nodes
                        .as_slice()
                        .get(right_idx as usize)
                        .map_or(0, BTreeNode::len);
                    if right_len > MIN_KEYS {
                        let (sk, sv) = self.remove_min_from(right_idx)?;
                        let node = self.nodes.as_mut_slice().get_mut(cur as usize)?;
                        let old_k = core::mem::replace(node.keys.as_mut_slice().get_mut(idx)?, sk);
                        let old_v = core::mem::replace(node.vals.as_mut_slice().get_mut(idx)?, sv);
                        self.len -= 1;
                        return Some((old_k, old_v));
                    }

                    cur = self.merge_children(cur, idx);
                }
                Err(idx) => {
                    if is_leaf {
                        return None;
                    }

                    cur = self.ensure_child_above_min(cur, idx);
                }
            }
        }
    }

    /// Iterates over all `(&K, &V)` pairs whose keys fall within `range` in ascending order.
    pub fn range<Q, R>(&self, range: R) -> BTreeMapRangeIter<'_, K, V, Q, R>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        R: RangeBounds<Q>,
    {
        let mut inner = BTreeMapIter {
            nodes: self.nodes.as_slice(),
            stack: [(NONE_NODE, 0); MAX_HEIGHT],
            depth: 0,
            remaining: self.len,
        };

        match range.start_bound() {
            Bound::Unbounded => inner.descend_left(self.root),
            Bound::Included(k) => inner.seek_start(self.root, k, false),
            Bound::Excluded(k) => inner.seek_start(self.root, k, true),
        }

        BTreeMapRangeIter {
            inner,
            range,
            _marker: core::marker::PhantomData,
        }
    }
}

/// Ascending iterator over `(&K, &V)` in a [`BTreeMap`].
pub struct BTreeMapIter<'a, K, V> {
    nodes: &'a [BTreeNode<K, V>],
    stack: [(u32, usize); MAX_HEIGHT],
    depth: usize,
    remaining: usize,
}

impl<K, V> fmt::Debug for BTreeMapIter<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BTreeMapIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<K, V> BTreeMapIter<'_, K, V> {
    fn descend_left(&mut self, mut cur: u32) {
        while cur != NONE_NODE {
            if let Some(slot) = self.stack.get_mut(self.depth) {
                *slot = (cur, 0);
                self.depth += 1;
            } else {
                break;
            }

            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };

            if node.is_leaf {
                break;
            }

            cur = node.children.first().copied().unwrap_or(NONE_NODE);
        }
    }

    fn seek_start<Q>(&mut self, mut cur: u32, key: &Q, exclude_equal: bool)
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        while cur != NONE_NODE {
            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };

            let idx = match node.search(key) {
                Ok(i) => {
                    if exclude_equal {
                        i + 1
                    } else {
                        if let Some(slot) = self.stack.get_mut(self.depth) {
                            *slot = (cur, i);
                            self.depth += 1;
                        }

                        return;
                    }
                }
                Err(i) => i,
            };

            if idx < node.len()
                && let Some(slot) = self.stack.get_mut(self.depth)
            {
                *slot = (cur, idx);
                self.depth += 1;
            }

            if node.is_leaf {
                break;
            }

            cur = node.children.get(idx).copied().unwrap_or(NONE_NODE);
        }
    }
}

impl<'a, K, V> Iterator for BTreeMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        while self.depth > 0 {
            let (node_idx, key_idx) = *self.stack.get(self.depth - 1)?;
            let node = self.nodes.get(node_idx as usize)?;
            if key_idx >= node.len() {
                self.depth -= 1;
                continue;
            }

            let pair = (
                node.keys.as_slice().get(key_idx)?,
                node.vals.as_slice().get(key_idx)?,
            );

            if let Some(top) = self.stack.get_mut(self.depth - 1) {
                top.1 = key_idx + 1;
            }

            if !node.is_leaf {
                let right_child = node.children.get(key_idx + 1).copied().unwrap_or(NONE_NODE);
                self.descend_left(right_child);
            }

            self.remaining = self.remaining.saturating_sub(1);
            return Some(pair);
        }

        None
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for BTreeMapIter<'_, K, V> {}
impl<K, V> FusedIterator for BTreeMapIter<'_, K, V> {}

impl<'b, K, V> IntoIterator for &'b BTreeMap<'_, K, V> {
    type Item = (&'b K, &'b V);
    type IntoIter = BTreeMapIter<'b, K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Descending iterator over `(&K, &V)` in a [`BTreeMap`].
pub struct BTreeMapRevIter<'a, K, V> {
    nodes: &'a [BTreeNode<K, V>],
    stack: [(u32, usize); MAX_HEIGHT],
    depth: usize,
    remaining: usize,
}

impl<K, V> fmt::Debug for BTreeMapRevIter<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BTreeMapRevIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<K, V> BTreeMapRevIter<'_, K, V> {
    fn descend_right(&mut self, mut cur: u32) {
        while cur != NONE_NODE {
            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };

            if let Some(slot) = self.stack.get_mut(self.depth) {
                *slot = (cur, node.len());
                self.depth += 1;
            } else {
                break;
            }

            if node.is_leaf {
                break;
            }

            cur = node.children.get(node.len()).copied().unwrap_or(NONE_NODE);
        }
    }
}

impl<'a, K, V> Iterator for BTreeMapRevIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        while self.depth > 0 {
            let (node_idx, count_left) = *self.stack.get(self.depth - 1)?;
            if count_left == 0 {
                self.depth -= 1;
                continue;
            }

            let key_idx = count_left - 1;
            let node = self.nodes.get(node_idx as usize)?;
            let pair = (
                node.keys.as_slice().get(key_idx)?,
                node.vals.as_slice().get(key_idx)?,
            );

            if let Some(top) = self.stack.get_mut(self.depth - 1) {
                top.1 = key_idx;
            }

            if !node.is_leaf {
                let left_child = node.children.get(key_idx).copied().unwrap_or(NONE_NODE);
                self.descend_right(left_child);
            }

            self.remaining = self.remaining.saturating_sub(1);
            return Some(pair);
        }

        None
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for BTreeMapRevIter<'_, K, V> {}
impl<K, V> FusedIterator for BTreeMapRevIter<'_, K, V> {}

/// Bounded range iterator over `(&K, &V)` in a [`BTreeMap`].
pub struct BTreeMapRangeIter<'a, K, V, Q: ?Sized, R> {
    inner: BTreeMapIter<'a, K, V>,
    range: R,
    _marker: core::marker::PhantomData<fn(&Q)>,
}

impl<K, V, Q: ?Sized, R> fmt::Debug for BTreeMapRangeIter<'_, K, V, Q, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BTreeMapRangeIter").finish()
    }
}

impl<'a, K, V, Q, R> Iterator for BTreeMapRangeIter<'a, K, V, Q, R>
where
    K: Borrow<Q>,
    Q: Ord + ?Sized,
    R: RangeBounds<Q>,
{
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        let (k, v) = self.inner.next()?;
        let in_bounds = match self.range.end_bound() {
            Bound::Unbounded => true,
            Bound::Included(hi) => k.borrow() <= hi,
            Bound::Excluded(hi) => k.borrow() < hi,
        };

        if in_bounds {
            Some((k, v))
        } else {
            self.inner.depth = 0;
            None
        }
    }
}

impl<K, V, Q, R> FusedIterator for BTreeMapRangeIter<'_, K, V, Q, R>
where
    K: Borrow<Q>,
    Q: Ord + ?Sized,
    R: RangeBounds<Q>,
{
}

/// Fixed-capacity ordered set carved from an [`Arena`], backed by [`BTreeMap`].
pub struct BTreeSet<'a, K> {
    inner: BTreeMap<'a, K, ()>,
}

impl<K> fmt::Debug for BTreeSet<'_, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BTreeSet")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'a, K> BTreeSet<'a, K> {
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize) -> Result<Self, AllocError> {
        Ok(Self {
            inner: BTreeMap::new_in(arena, capacity)?,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.inner.is_full()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    #[must_use]
    #[inline]
    pub fn first(&self) -> Option<&K> {
        self.inner.first_key_value().map(|(k, ())| k)
    }

    #[must_use]
    #[inline]
    pub fn last(&self) -> Option<&K> {
        self.inner.last_key_value().map(|(k, ())| k)
    }

    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &K> + FusedIterator + use<'_, K> {
        self.inner.iter().map(|(k, ())| k)
    }

    #[inline]
    pub fn iter_rev(&self) -> impl ExactSizeIterator<Item = &K> + FusedIterator + use<'_, K> {
        self.inner.iter_rev().map(|(k, ())| k)
    }
}

impl<K: Ord> BTreeSet<'_, K> {
    #[inline]
    pub fn insert(&mut self, value: K) -> Result<bool, FullError<K>> {
        match self.inner.insert(value, ()) {
            Ok(None) => Ok(true),
            Ok(Some(())) => Ok(false),
            Err(FullError((k, ()))) => Err(FullError(k)),
        }
    }

    #[must_use]
    #[inline]
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.contains_key(value)
    }

    #[inline]
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.remove(value).is_some()
    }

    #[inline]
    pub fn take<Q>(&mut self, value: &Q) -> Option<K>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.remove_entry(value).map(|(k, ())| k)
    }

    #[inline]
    pub fn pop_first(&mut self) -> Option<K> {
        self.inner.pop_first().map(|(k, ())| k)
    }

    #[inline]
    pub fn pop_last(&mut self) -> Option<K> {
        self.inner.pop_last().map(|(k, ())| k)
    }

    #[inline]
    pub fn range<'r, Q, R>(&'r self, range: R) -> impl FusedIterator<Item = &'r K>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        R: RangeBounds<Q> + 'r,
    {
        self.inner.range(range).map(|(k, ())| k)
    }
}
