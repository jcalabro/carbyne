//! Compressed byte-slice [`RadixTree`] (PATRICIA trie) backed by a flat 32-bit index node pool
//! and contiguous `Arena` edge-label slab (`#![forbid(unsafe_code)]`).
//!
//! Supports `O(|key|)` lookup, insertion, edge splitting with zero extra byte copies, removal
//! with dead-branch pruning, longest-prefix matching, and lexicographic prefix traversal.

use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::{FixedVec, FullError};

const NONE_NODE: u32 = u32::MAX;
const FREE_TAG: u32 = u32::MAX - 1;
const MAX_RADIX_NODES: usize = (u32::MAX - 2) as usize;

struct RadixNode<V> {
    edge_off: u32,
    edge_len: u32,
    first_child: u32,
    next_sibling: u32,
    value: Option<V>,
}

const _: () = assert!(size_of::<RadixNode<u64>>() <= 32);

/// Fixed-capacity compressed prefix trie over `&[u8]` keys carved from an [`Arena`].
pub struct RadixTree<'a, V> {
    nodes: FixedVec<'a, RadixNode<V>>,
    labels: FixedVec<'a, u8>,
    root: u32,
    free_head: u32,
    len: usize,
}

impl<V> fmt::Debug for RadixTree<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RadixTree")
            .field("len", &self.len)
            .field("nodes", &self.nodes.len())
            .field("label_bytes", &self.labels.len())
            .finish()
    }
}

#[inline]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let mut i = 0usize;
    for (&x, &y) in a.iter().zip(b.iter()) {
        if x != y {
            break;
        }

        i += 1;
    }

    i
}

impl<'a, V> RadixTree<'a, V> {
    /// Carves a [`RadixTree`] with room for `max_nodes` internal+leaf nodes and `max_label_bytes`
    /// of edge label bytes.
    pub fn new_in(
        arena: &mut Arena<'a>,
        max_nodes: usize,
        max_label_bytes: usize,
    ) -> Result<Self, AllocError> {
        if max_nodes > MAX_RADIX_NODES || max_label_bytes > u32::MAX as usize {
            return Err(AllocError::LayoutOverflow);
        }

        let mut nodes = FixedVec::new_in(arena, max_nodes)?;
        let labels = FixedVec::new_in(arena, max_label_bytes)?;
        let root = if max_nodes > 0 {
            let _ = nodes.try_push(RadixNode {
                edge_off: 0,
                edge_len: 0,
                first_child: NONE_NODE,
                next_sibling: NONE_NODE,
                value: None,
            });

            0
        } else {
            NONE_NODE
        };

        Ok(Self {
            nodes,
            labels,
            root,
            free_head: NONE_NODE,
            len: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn label_bytes_used(&self) -> usize {
        self.labels.len()
    }

    /// Removes all keys and resets the node and edge-label pools.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.labels.clear();
        self.free_head = NONE_NODE;
        self.len = 0;

        if self.nodes.capacity() > 0 {
            let _ = self.nodes.try_push(RadixNode {
                edge_off: 0,
                edge_len: 0,
                first_child: NONE_NODE,
                next_sibling: NONE_NODE,
                value: None,
            });

            self.root = 0;
        } else {
            self.root = NONE_NODE;
        }
    }

    #[inline]
    fn edge_bytes(&self, node_idx: u32) -> &[u8] {
        let Some(n) = self.nodes.as_slice().get(node_idx as usize) else {
            return &[];
        };

        let start = n.edge_off as usize;
        let end = start + n.edge_len as usize;
        self.labels.as_slice().get(start..end).unwrap_or(&[])
    }

    #[inline]
    fn edge_first_byte(&self, node_idx: u32) -> Option<u8> {
        self.edge_bytes(node_idx).first().copied()
    }

    #[inline]
    fn has_free_nodes(&self, needed: usize) -> bool {
        let mut free = self.nodes.remaining();
        if free >= needed {
            return true;
        }

        let mut cur = self.free_head;
        while cur != NONE_NODE && free < needed {
            free += 1;
            cur = self
                .nodes
                .as_slice()
                .get(cur as usize)
                .map_or(NONE_NODE, |n| n.next_sibling);
        }

        free >= needed
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn alloc_node(&mut self, edge_off: u32, edge_len: u32, value: Option<V>) -> Option<u32> {
        if self.free_head != NONE_NODE {
            let idx = self.free_head;
            let node = self.nodes.as_mut_slice().get_mut(idx as usize)?;
            invariant!(node.first_child == FREE_TAG);
            self.free_head = node.next_sibling;

            *node = RadixNode {
                edge_off,
                edge_len,
                first_child: NONE_NODE,
                next_sibling: NONE_NODE,
                value,
            };

            return Some(idx);
        }

        if self.nodes.is_full() {
            return None;
        }

        let idx = self.nodes.len() as u32;
        let _ = self.nodes.try_push(RadixNode {
            edge_off,
            edge_len,
            first_child: NONE_NODE,
            next_sibling: NONE_NODE,
            value,
        });

        Some(idx)
    }

    #[inline]
    fn free_node(&mut self, idx: u32) {
        if let Some(node) = self.nodes.as_mut_slice().get_mut(idx as usize) {
            node.value = None;
            node.first_child = FREE_TAG;
            node.next_sibling = self.free_head;
            self.free_head = idx;
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn append_label(&mut self, bytes: &[u8]) -> Option<(u32, u32)> {
        if bytes.len() > self.labels.remaining() {
            return None;
        }

        let off = self.labels.len() as u32;
        let len = u32::try_from(bytes.len()).ok()?;
        let _ = self.labels.try_extend_copied(bytes);
        Some((off, len))
    }

    /// Finds the child of `parent` whose edge starts with `first_byte`.
    #[inline]
    fn find_child(&self, parent: u32, first_byte: u8) -> Option<u32> {
        let mut cur = self.nodes.as_slice().get(parent as usize)?.first_child;
        while cur != NONE_NODE {
            if let Some(b) = self.edge_first_byte(cur) {
                if b == first_byte {
                    return Some(cur);
                }

                if b > first_byte {
                    return None;
                }
            }

            cur = self.nodes.as_slice().get(cur as usize)?.next_sibling;
        }

        None
    }

    /// Inserts `child` into `parent`'s sorted sibling list by first edge byte.
    fn link_child_sorted(&mut self, parent: u32, child: u32, first_byte: u8) {
        let mut prev = NONE_NODE;
        let mut cur = self
            .nodes
            .as_slice()
            .get(parent as usize)
            .map_or(NONE_NODE, |n| n.first_child);
        while cur != NONE_NODE {
            if let Some(b) = self.edge_first_byte(cur)
                && b > first_byte
            {
                break;
            }

            prev = cur;
            cur = self
                .nodes
                .as_slice()
                .get(cur as usize)
                .map_or(NONE_NODE, |n| n.next_sibling);
        }

        if let Some(c) = self.nodes.as_mut_slice().get_mut(child as usize) {
            c.next_sibling = cur;
        }

        if prev == NONE_NODE {
            if let Some(p) = self.nodes.as_mut_slice().get_mut(parent as usize) {
                p.first_child = child;
            }
        } else if let Some(pr) = self.nodes.as_mut_slice().get_mut(prev as usize) {
            pr.next_sibling = child;
        }
    }

    /// Replaces `old_child` with `new_child` in `parent`'s sibling list (preserving sort order).
    fn replace_child_link(&mut self, parent: u32, old_child: u32, new_child: u32) {
        let old_next = self
            .nodes
            .as_slice()
            .get(old_child as usize)
            .map_or(NONE_NODE, |n| n.next_sibling);
        let first = self
            .nodes
            .as_slice()
            .get(parent as usize)
            .map_or(NONE_NODE, |n| n.first_child);
        if first == old_child {
            if let Some(p) = self.nodes.as_mut_slice().get_mut(parent as usize) {
                p.first_child = new_child;
            }
        } else {
            let mut cur = first;
            while cur != NONE_NODE {
                let nxt = self
                    .nodes
                    .as_slice()
                    .get(cur as usize)
                    .map_or(NONE_NODE, |n| n.next_sibling);
                if nxt == old_child {
                    if let Some(c) = self.nodes.as_mut_slice().get_mut(cur as usize) {
                        c.next_sibling = new_child;
                    }

                    break;
                }

                cur = nxt;
            }
        }

        if let Some(nc) = self.nodes.as_mut_slice().get_mut(new_child as usize) {
            nc.next_sibling = old_next;
        }
    }

    fn unlink_child(&mut self, parent: u32, child: u32) {
        let child_next = self
            .nodes
            .as_slice()
            .get(child as usize)
            .map_or(NONE_NODE, |n| n.next_sibling);
        let first = self
            .nodes
            .as_slice()
            .get(parent as usize)
            .map_or(NONE_NODE, |n| n.first_child);
        if first == child {
            if let Some(p) = self.nodes.as_mut_slice().get_mut(parent as usize) {
                p.first_child = child_next;
            }
        } else {
            let mut cur = first;
            while cur != NONE_NODE {
                let nxt = self
                    .nodes
                    .as_slice()
                    .get(cur as usize)
                    .map_or(NONE_NODE, |n| n.next_sibling);
                if nxt == child {
                    if let Some(c) = self.nodes.as_mut_slice().get_mut(cur as usize) {
                        c.next_sibling = child_next;
                    }

                    break;
                }

                cur = nxt;
            }
        }
    }

    /// Inserts `(key, value)`, replacing and returning the previous value if `key` already exists.
    ///
    /// Atomic: returns `Err(FullError(value))` without mutating the tree if node or label pools
    /// cannot satisfy the insertion.
    #[allow(clippy::cast_possible_truncation)]
    pub fn insert(&mut self, key: &[u8], value: V) -> Result<Option<V>, FullError<V>> {
        if self.root == NONE_NODE {
            return Err(FullError(value));
        }

        let mut cur = self.root;
        let mut rem = key;
        loop {
            let Some(&first_b) = rem.first() else {
                if let Some(node) = self.nodes.as_mut_slice().get_mut(cur as usize) {
                    let prev = node.value.replace(value);
                    if prev.is_none() {
                        self.len += 1;
                    }

                    return Ok(prev);
                }

                return Err(FullError(value));
            };

            let Some(child) = self.find_child(cur, first_b) else {
                // Brand new leaf child under `cur`.
                if !self.has_free_nodes(1) || rem.len() > self.labels.remaining() {
                    return Err(FullError(value));
                }

                let Some((off, len)) = self.append_label(rem) else {
                    return Err(FullError(value));
                };

                let Some(leaf) = self.alloc_node(off, len, Some(value)) else {
                    invariant!(false);
                    loop {
                        core::hint::spin_loop();
                    }
                };

                self.link_child_sorted(cur, leaf, first_b);
                self.len += 1;
                return Ok(None);
            };

            let (edge_off, edge_len) = {
                let Some(cn) = self.nodes.as_slice().get(child as usize) else {
                    return Err(FullError(value));
                };

                (cn.edge_off, cn.edge_len as usize)
            };

            let lcp = common_prefix_len(rem, self.edge_bytes(child));
            invariant!(lcp >= 1);

            if lcp == edge_len {
                // Full edge matched; descend into `child`.
                rem = rem.get(lcp..).unwrap_or(&[]);
                cur = child;
                continue;
            }

            // Partial edge match: split `child` at `lcp`.
            let suffix = rem.get(lcp..).unwrap_or(&[]);
            let need_nodes = if suffix.is_empty() { 1 } else { 2 };
            if !self.has_free_nodes(need_nodes) || suffix.len() > self.labels.remaining() {
                return Err(FullError(value));
            }

            // Zero-copy edge split: `split_node` gets `(edge_off, lcp)` and `child` gets
            // `(edge_off + lcp, edge_len - lcp)`.
            if suffix.is_empty() {
                let Some(split_node) = self.alloc_node(edge_off, lcp as u32, Some(value)) else {
                    invariant!(false);
                    loop {
                        core::hint::spin_loop();
                    }
                };

                self.replace_child_link(cur, child, split_node);

                if let Some(cn) = self.nodes.as_mut_slice().get_mut(child as usize) {
                    cn.edge_off = edge_off + lcp as u32;
                    cn.edge_len = (edge_len - lcp) as u32;
                    cn.next_sibling = NONE_NODE;
                }

                let child_first = self.edge_first_byte(child).unwrap_or(0);
                self.link_child_sorted(split_node, child, child_first);
            } else {
                let Some(split_node) = self.alloc_node(edge_off, lcp as u32, None) else {
                    invariant!(false);
                    loop {
                        core::hint::spin_loop();
                    }
                };

                self.replace_child_link(cur, child, split_node);

                if let Some(cn) = self.nodes.as_mut_slice().get_mut(child as usize) {
                    cn.edge_off = edge_off + lcp as u32;
                    cn.edge_len = (edge_len - lcp) as u32;
                    cn.next_sibling = NONE_NODE;
                }

                let child_first = self.edge_first_byte(child).unwrap_or(0);
                self.link_child_sorted(split_node, child, child_first);

                let suf_first = suffix.first().copied().unwrap_or(0);
                let Some((off, len)) = self.append_label(suffix) else {
                    invariant!(false);
                    loop {
                        core::hint::spin_loop();
                    }
                };

                let Some(leaf) = self.alloc_node(off, len, Some(value)) else {
                    invariant!(false);
                    loop {
                        core::hint::spin_loop();
                    }
                };

                self.link_child_sorted(split_node, leaf, suf_first);
            }

            self.len += 1;
            return Ok(None);
        }
    }

    /// Borrows the value for exact `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&V> {
        let idx = self.find_exact(key)?;
        self.nodes.as_slice().get(idx as usize)?.value.as_ref()
    }

    /// Mutably borrows the value for exact `key`.
    #[must_use]
    pub fn get_mut(&mut self, key: &[u8]) -> Option<&mut V> {
        let idx = self.find_exact(key)?;
        self.nodes
            .as_mut_slice()
            .get_mut(idx as usize)?
            .value
            .as_mut()
    }

    #[inline]
    fn find_exact(&self, key: &[u8]) -> Option<u32> {
        if self.root == NONE_NODE {
            return None;
        }

        let mut cur = self.root;
        let mut rem = key;
        while let Some(&first_b) = rem.first() {
            let child = self.find_child(cur, first_b)?;
            let edge = self.edge_bytes(child);
            if !rem.starts_with(edge) {
                return None;
            }

            rem = rem.get(edge.len()..)?;
            cur = child;
        }

        Some(cur)
    }

    /// Finds the longest stored key that is a prefix of `query`, returning `(matched_len, &V)`.
    #[must_use]
    pub fn longest_prefix_match(&self, query: &[u8]) -> Option<(usize, &V)> {
        if self.root == NONE_NODE {
            return None;
        }

        let mut cur = self.root;
        let mut matched = 0usize;
        let mut best: Option<(usize, u32)> = if self
            .nodes
            .as_slice()
            .get(cur as usize)
            .is_some_and(|n| n.value.is_some())
        {
            Some((0, cur))
        } else {
            None
        };

        let mut rem = query;
        while let Some(&first_b) = rem.first() {
            let Some(child) = self.find_child(cur, first_b) else {
                break;
            };

            let edge = self.edge_bytes(child);
            if !rem.starts_with(edge) {
                break;
            }

            matched += edge.len();
            rem = rem.get(edge.len()..).unwrap_or(&[]);
            cur = child;

            if self
                .nodes
                .as_slice()
                .get(cur as usize)
                .is_some_and(|n| n.value.is_some())
            {
                best = Some((matched, cur));
            }
        }

        let (len, idx) = best?;
        let val = self.nodes.as_slice().get(idx as usize)?.value.as_ref()?;
        Some((len, val))
    }

    /// Removes `key`, pruning empty leaf nodes and returning the removed value if present.
    pub fn remove(&mut self, key: &[u8]) -> Option<V> {
        if self.root == NONE_NODE {
            return None;
        }

        // Track ancestor chain for dead-leaf pruning (supports deep keys; falls back gracefully).
        let mut path = [NONE_NODE; 64];
        let mut depth = 0usize;
        let mut cur = self.root;
        let mut rem = key;

        while let Some(&first_b) = rem.first() {
            if let Some(slot) = path.get_mut(depth) {
                *slot = cur;
            }

            depth += 1;
            let child = self.find_child(cur, first_b)?;
            let edge = self.edge_bytes(child);
            if !rem.starts_with(edge) {
                return None;
            }

            rem = rem.get(edge.len()..)?;
            cur = child;
        }

        let removed = self
            .nodes
            .as_mut_slice()
            .get_mut(cur as usize)?
            .value
            .take()?;
        self.len -= 1;

        // Prune dead leaf nodes bottom-up along recorded ancestors.
        let mut node = cur;
        let mut d = depth.min(path.len());
        while d > 0 {
            d -= 1;
            let parent = path.get(d).copied().unwrap_or(NONE_NODE);
            let is_dead = self
                .nodes
                .as_slice()
                .get(node as usize)
                .is_some_and(|n| n.value.is_none() && n.first_child == NONE_NODE);
            if !is_dead {
                break;
            }

            self.unlink_child(parent, node);
            self.free_node(node);
            node = parent;
        }

        Some(removed)
    }

    /// Visits every `(key, &V)` in lexicographic order using caller-provided `key_buf`.
    pub fn for_each<F>(&self, key_buf: &mut FixedVec<'_, u8>, mut visit: F)
    where
        F: FnMut(&[u8], &V),
    {
        if self.root == NONE_NODE {
            return;
        }

        key_buf.clear();
        self.visit_subtree(self.root, key_buf, &mut visit);
    }

    /// Visits every `(key, &V)` whose key begins with `prefix` in lexicographic order.
    pub fn for_each_with_prefix<F>(
        &self,
        prefix: &[u8],
        key_buf: &mut FixedVec<'_, u8>,
        mut visit: F,
    ) where
        F: FnMut(&[u8], &V),
    {
        if self.root == NONE_NODE {
            return;
        }

        key_buf.clear();
        let mut cur = self.root;
        let mut rem = prefix;

        while let Some(&first_b) = rem.first() {
            let Some(child) = self.find_child(cur, first_b) else {
                return;
            };

            let edge = self.edge_bytes(child);
            let lcp = common_prefix_len(rem, edge);
            if lcp < rem.len() && lcp < edge.len() {
                return;
            }

            if key_buf.try_extend_copied(edge).is_err() {
                return;
            }

            cur = child;
            if lcp == rem.len() {
                break;
            }

            rem = rem.get(edge.len()..).unwrap_or(&[]);
        }

        self.visit_subtree(cur, key_buf, &mut visit);
    }

    fn visit_subtree<F>(&self, start: u32, key_buf: &mut FixedVec<'_, u8>, visit: &mut F)
    where
        F: FnMut(&[u8], &V),
    {
        // Iterative DFS stack: `(node_idx, next_child_to_visit, key_len_before_node)`.
        let mut stack = [(NONE_NODE, NONE_NODE, 0usize); 64];
        let mut sp = 0usize;

        if let Some(n) = self.nodes.as_slice().get(start as usize) {
            if let Some(v) = n.value.as_ref() {
                visit(key_buf.as_slice(), v);
            }

            if n.first_child != NONE_NODE
                && let Some(slot) = stack.get_mut(0)
            {
                *slot = (start, n.first_child, key_buf.len());
                sp = 1;
            }
        }

        while sp > 0 {
            let (parent, child, _) = stack
                .get(sp - 1)
                .copied()
                .unwrap_or((NONE_NODE, NONE_NODE, 0));
            if child == NONE_NODE {
                sp -= 1;
                if sp > 0 {
                    let prev_len = stack.get(sp).map_or(0, |s| s.2);
                    key_buf.truncate(prev_len);
                }

                continue;
            }

            let next_sib = self
                .nodes
                .as_slice()
                .get(child as usize)
                .map_or(NONE_NODE, |n| n.next_sibling);
            if let Some(top) = stack.get_mut(sp - 1) {
                top.1 = next_sib;
            }

            let saved_len = key_buf.len();
            let edge = self.edge_bytes(child);
            if key_buf.try_extend_copied(edge).is_err() {
                key_buf.truncate(saved_len);
                continue;
            }

            if let Some(cn) = self.nodes.as_slice().get(child as usize) {
                if let Some(v) = cn.value.as_ref() {
                    visit(key_buf.as_slice(), v);
                }

                if cn.first_child != NONE_NODE && sp < stack.len() {
                    if let Some(slot) = stack.get_mut(sp) {
                        *slot = (child, cn.first_child, saved_len);
                    }

                    sp += 1;
                    let _ = parent;
                    continue;
                }
            }

            key_buf.truncate(saved_len);
        }
    }
}
