//! Path-compressed binary radix IP prefix trie for Longest-Prefix Match (LPM).
//!
//! Arena-backed, zero-allocation after construction, 32-bit node indices with free-list reuse,
//! and Struct-of-Arrays separation between cache-dense topology nodes (`16` B IPv4, `32` B IPv6)
//! and cold payload values.

use core::fmt;
use core::mem::size_of;

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_collections::CapError;
use carbyne_sys::invariant;

use crate::{IpAddr, IpNet, Ipv4Addr, Ipv4Net, Ipv6Addr, Ipv6Net};

const NONE: u32 = u32::MAX;
const FLAG_IN_USE: u8 = 1 << 0;
const FLAG_HAS_VAL: u8 = 1 << 1;

#[inline]
const fn bit_v4(bits: u32, idx: u8) -> usize {
    ((bits >> (31u8.wrapping_sub(idx) & 31)) & 1) as usize
}

#[inline]
const fn mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32u8.wrapping_sub(prefix_len) & 31)
    }
}

#[inline]
const fn common_prefix_v4(a: u32, a_len: u8, b: u32, b_len: u8) -> u8 {
    let min_len = if a_len < b_len { a_len } else { b_len };
    let diff = a ^ b;
    #[allow(clippy::cast_possible_truncation)]
    let lz = diff.leading_zeros() as u8;
    if lz < min_len { lz } else { min_len }
}

#[inline]
const fn bit_v6(bits: u128, idx: u8) -> usize {
    #[allow(clippy::cast_possible_truncation)]
    let word = if idx < 64 {
        (bits >> 64) as u64
    } else {
        bits as u64
    };

    ((word >> (63u8.wrapping_sub(idx) & 63)) & 1) as usize
}

#[inline]
const fn mask_v6(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128u8.wrapping_sub(prefix_len) & 127)
    }
}

#[inline]
const fn common_prefix_v6(a: u128, a_len: u8, b: u128, b_len: u8) -> u8 {
    let min_len = if a_len < b_len { a_len } else { b_len };
    let diff = a ^ b;
    #[allow(clippy::cast_possible_truncation)]
    let lz = diff.leading_zeros() as u8;
    if lz < min_len { lz } else { min_len }
}

#[inline]
fn trie_chunk_specs<Topo, V>(
    cap: usize,
    base_align: Align,
) -> Result<([(usize, Align); 2], Align), AllocError> {
    const MAX_BYTES: usize = isize::MAX as usize;
    let topo_align = Align::CACHE_LINE.min(base_align).max(Align::of::<Topo>());
    let val_align = Align::of::<Option<V>>();
    if topo_align > base_align || val_align > base_align {
        return Err(AllocError::AlignmentExceedsBase);
    }

    let topo_bytes = cap
        .checked_mul(size_of::<Topo>())
        .filter(|&b| b <= MAX_BYTES)
        .ok_or(AllocError::LayoutOverflow)?;
    let val_bytes = cap
        .checked_mul(size_of::<Option<V>>())
        .filter(|&b| b <= MAX_BYTES)
        .ok_or(AllocError::LayoutOverflow)?;
    Ok((
        [(topo_bytes, topo_align), (val_bytes, val_align)],
        topo_align,
    ))
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
struct V4Topo {
    children: [u32; 2],
    prefix: u32,
    prefix_len: u8,
    flags: u8,
    _pad: [u8; 2],
}

const _: () = assert!(size_of::<V4Topo>() == 16);

impl V4Topo {
    #[inline]
    const fn free(next_free: u32) -> Self {
        Self {
            children: [next_free, NONE],
            prefix: 0,
            prefix_len: 0,
            flags: 0,
            _pad: [0; 2],
        }
    }

    #[inline]
    const fn in_use(&self) -> bool {
        (self.flags & FLAG_IN_USE) != 0
    }

    #[inline]
    const fn has_val(&self) -> bool {
        (self.flags & FLAG_HAS_VAL) != 0
    }

    #[inline]
    const fn child(&self, branch: usize) -> u32 {
        let [c0, c1] = self.children;
        if branch == 0 { c0 } else { c1 }
    }

    #[inline]
    const fn set_child(&mut self, branch: usize, idx: u32) {
        let [c0, c1] = &mut self.children;
        if branch == 0 {
            *c0 = idx;
        } else {
            *c1 = idx;
        }
    }
}

/// Arena-backed path-compressed binary radix trie for IPv4 Longest-Prefix Match.
///
/// Storing `N` prefixes requires at most `2 * N` nodes in the worst case.
pub struct Ipv4PrefixTrie<'a, V> {
    topo: &'a mut [V4Topo],
    values: &'a mut [Option<V>],
    root: u32,
    free_head: u32,
    active_nodes: usize,
    len: usize,
}

impl<V: fmt::Debug> fmt::Debug for Ipv4PrefixTrie<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ipv4PrefixTrie")
            .field("len", &self.len)
            .field("active_nodes", &self.active_nodes)
            .field("capacity_nodes", &self.topo.len())
            .finish()
    }
}

impl<'a, V> Ipv4PrefixTrie<'a, V> {
    /// Carves a fixed-capacity IPv4 prefix trie inside `arena`.
    /// Leaves `arena` completely unmodified on allocation failure.
    pub fn new_in(arena: &mut Arena<'a>, max_nodes: usize) -> Result<Self, AllocError> {
        let cap = max_nodes.min((NONE - 1) as usize);
        let (chunks, topo_align) = trie_chunk_specs::<V4Topo, V>(cap, arena.base_alignment())?;
        arena.ensure_chunks_fit(&chunks)?;

        let topo = arena.alloc_with_aligned(cap, topo_align, |i| {
            #[allow(clippy::cast_possible_truncation)]
            let next = if i + 1 < cap { (i + 1) as u32 } else { NONE };
            V4Topo::free(next)
        })?;

        let values = arena.alloc_with(cap, |_| None)?;
        let free_head = if cap == 0 { NONE } else { 0 };
        Ok(Self {
            topo,
            values,
            root: NONE,
            free_head,
            active_nodes: 0,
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
    pub const fn active_nodes(&self) -> usize {
        self.active_nodes
    }

    #[must_use]
    #[inline]
    pub const fn node_capacity(&self) -> usize {
        self.topo.len()
    }

    /// Removes all entries and resets the free list in `O(capacity)`.
    pub fn clear(&mut self) {
        let cap = self.topo.len();
        for (i, slot) in self.topo.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let next = if i + 1 < cap { (i + 1) as u32 } else { NONE };
            *slot = V4Topo::free(next);
        }

        for v in self.values.iter_mut() {
            *v = None;
        }

        self.root = NONE;
        self.free_head = if cap == 0 { NONE } else { 0 };
        self.active_nodes = 0;
        self.len = 0;
    }

    #[inline]
    const fn free_nodes_remaining(&self) -> usize {
        self.topo.len().saturating_sub(self.active_nodes)
    }

    fn alloc_node(
        &mut self,
        prefix: u32,
        prefix_len: u8,
        value: Option<V>,
    ) -> Result<u32, CapError> {
        let idx = self.free_head;
        if idx == NONE {
            return Err(CapError);
        }

        let i = idx as usize;
        let (Some(slot), Some(val_slot)) = (self.topo.get_mut(i), self.values.get_mut(i)) else {
            return Err(CapError);
        };

        invariant!(!slot.in_use());
        let next = slot.children[0];
        let flags = FLAG_IN_USE | if value.is_some() { FLAG_HAS_VAL } else { 0 };

        *slot = V4Topo {
            children: [NONE, NONE],
            prefix,
            prefix_len,
            flags,
            _pad: [0; 2],
        };

        *val_slot = value;
        self.free_head = next;
        self.active_nodes = self.active_nodes.saturating_add(1);
        Ok(idx)
    }

    fn free_node(&mut self, idx: u32) {
        if idx == NONE {
            return;
        }

        let i = idx as usize;
        if let Some(slot) = self.topo.get_mut(i) {
            invariant!(slot.in_use());
            *slot = V4Topo::free(self.free_head);
            if let Some(v) = self.values.get_mut(i) {
                *v = None;
            }

            self.free_head = idx;
            self.active_nodes = self.active_nodes.saturating_sub(1);
        }
    }

    /// Inserts or replaces `net -> value`, returning any previous value for the exact prefix.
    ///
    /// Atomic on capacity exhaustion: if the trie lacks free nodes to split an edge, the trie
    /// remains completely unmodified and `Err(CapError)` is returned.
    pub fn insert(&mut self, net: Ipv4Net, value: V) -> Result<Option<V>, CapError> {
        let plen = net.prefix_len();
        let prefix = net.addr().to_bits() & mask_v4(plen);

        if self.root == NONE {
            let idx = self.alloc_node(prefix, plen, Some(value))?;
            self.root = idx;
            self.len = self.len.saturating_add(1);
            return Ok(None);
        }

        let mut parent: u32 = NONE;
        let mut parent_branch = 0usize;
        let mut cur = self.root;

        loop {
            let Some(&node_copy) = self.topo.get(cur as usize) else {
                return Err(CapError);
            };

            let cur_prefix = node_copy.prefix;
            let cur_len = node_copy.prefix_len;
            let common = common_prefix_v4(cur_prefix, cur_len, prefix, plen);

            if common == cur_len && common == plen {
                let i = cur as usize;
                let (Some(t), Some(vslot)) = (self.topo.get_mut(i), self.values.get_mut(i)) else {
                    return Err(CapError);
                };

                t.flags |= FLAG_HAS_VAL;
                let prev = vslot.replace(value);
                if prev.is_none() {
                    self.len = self.len.saturating_add(1);
                }

                return Ok(prev);
            }

            if common == cur_len {
                let branch = bit_v4(prefix, cur_len);
                let child = node_copy.child(branch);
                if child == NONE {
                    let leaf = self.alloc_node(prefix, plen, Some(value))?;
                    if let Some(node) = self.topo.get_mut(cur as usize) {
                        node.set_child(branch, leaf);
                    }

                    self.len = self.len.saturating_add(1);
                    return Ok(None);
                }

                parent = cur;
                parent_branch = branch;
                cur = child;
                continue;
            }

            if common == plen {
                let new_idx = self.alloc_node(prefix, plen, Some(value))?;
                let cur_branch = bit_v4(cur_prefix, plen);
                if let Some(node) = self.topo.get_mut(new_idx as usize) {
                    node.set_child(cur_branch, cur);
                }

                self.set_child_or_root(parent, parent_branch, new_idx);
                self.len = self.len.saturating_add(1);
                return Ok(None);
            }

            if self.free_nodes_remaining() < 2 {
                return Err(CapError);
            }

            let split_prefix = prefix & mask_v4(common);
            let split_idx = self.alloc_node(split_prefix, common, None)?;
            let leaf_idx = self.alloc_node(prefix, plen, Some(value))?;
            let cur_branch = bit_v4(cur_prefix, common);
            let leaf_branch = bit_v4(prefix, common);
            invariant!(cur_branch != leaf_branch);

            if let Some(split) = self.topo.get_mut(split_idx as usize) {
                split.set_child(cur_branch, cur);
                split.set_child(leaf_branch, leaf_idx);
            }

            self.set_child_or_root(parent, parent_branch, split_idx);
            self.len = self.len.saturating_add(1);
            return Ok(None);
        }
    }

    #[inline]
    fn set_child_or_root(&mut self, parent: u32, branch: usize, child: u32) {
        if parent == NONE {
            self.root = child;
        } else if let Some(p) = self.topo.get_mut(parent as usize) {
            p.set_child(branch, child);
        }
    }

    /// Removes an exact prefix from the trie, pruning redundant internal nodes back to the free list.
    pub fn remove(&mut self, net: Ipv4Net) -> Option<V> {
        let plen = net.prefix_len();
        let prefix = net.addr().to_bits() & mask_v4(plen);
        if self.root == NONE {
            return None;
        }

        let mut path: [(u32, usize); 34] = [(NONE, 0); 34];
        let mut depth = 0usize;
        let mut cur = self.root;

        loop {
            let node_copy = *self.topo.get(cur as usize)?;
            let common = common_prefix_v4(node_copy.prefix, node_copy.prefix_len, prefix, plen);
            if common < node_copy.prefix_len {
                return None;
            }

            if node_copy.prefix_len == plen {
                let i = cur as usize;
                let removed = self.values.get_mut(i)?.take()?;
                if let Some(t) = self.topo.get_mut(i) {
                    t.flags &= !FLAG_HAS_VAL;
                }

                self.len = self.len.saturating_sub(1);
                let ancestors = path.get(..depth).unwrap_or(&[]);
                self.prune_upward(cur, ancestors);
                return Some(removed);
            }

            let branch = bit_v4(prefix, node_copy.prefix_len);
            let child = node_copy.child(branch);
            if child == NONE {
                return None;
            }

            if let Some(slot) = path.get_mut(depth) {
                *slot = (cur, branch);
                depth += 1;
            }

            cur = child;
        }
    }

    fn prune_upward(&mut self, mut node_idx: u32, path: &[(u32, usize)]) {
        let mut depth = path.len();
        loop {
            let Some(node) = self.topo.get(node_idx as usize) else {
                return;
            };

            let [c0, c1] = node.children;
            if node.has_val() || (c0 != NONE && c1 != NONE) {
                return;
            }

            let replacement = if c0 == NONE { c1 } else { c0 };
            self.free_node(node_idx);
            if depth == 0 {
                self.root = replacement;
                return;
            }

            depth -= 1;
            let Some(&(parent, branch)) = path.get(depth) else {
                return;
            };

            if let Some(p) = self.topo.get_mut(parent as usize) {
                p.set_child(branch, replacement);
            }

            node_idx = parent;
        }
    }

    /// Looks up an exact prefix match.
    #[must_use]
    pub fn get_exact(&self, net: Ipv4Net) -> Option<&V> {
        let plen = net.prefix_len();
        let prefix = net.addr().to_bits() & mask_v4(plen);
        let mut cur = self.root;

        while let Some(node) = self.topo.get(cur as usize) {
            let common = common_prefix_v4(node.prefix, node.prefix_len, prefix, plen);
            if common < node.prefix_len {
                return None;
            }

            if node.prefix_len == plen {
                return self.values.get(cur as usize)?.as_ref();
            }

            cur = node.child(bit_v4(prefix, node.prefix_len));
        }

        None
    }

    /// Performs Longest-Prefix Match (LPM) for `ip`, returning `(matched_prefix, &value)`.
    #[must_use]
    #[inline]
    pub fn longest_match(&self, ip: Ipv4Addr) -> Option<(Ipv4Net, &V)> {
        let idx = self.longest_match_index(ip)? as usize;
        let node = self.topo.get(idx)?;
        let val = self.values.get(idx)?.as_ref()?;
        let net = Ipv4Net::new(Ipv4Addr::from_bits(node.prefix), node.prefix_len).ok()?;
        Some((net, val))
    }

    /// Mutable Longest-Prefix Match (LPM) for `ip`.
    #[must_use]
    #[inline]
    pub fn longest_match_mut(&mut self, ip: Ipv4Addr) -> Option<(Ipv4Net, &mut V)> {
        let idx = self.longest_match_index(ip)? as usize;
        let node = self.topo.get(idx)?;
        let net = Ipv4Net::new(Ipv4Addr::from_bits(node.prefix), node.prefix_len).ok()?;
        let val = self.values.get_mut(idx)?.as_mut()?;
        Some((net, val))
    }

    #[must_use]
    #[inline]
    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        self.longest_match_index(ip).is_some()
    }

    #[inline]
    fn longest_match_index(&self, ip: Ipv4Addr) -> Option<u32> {
        let bits = ip.to_bits();
        let topo = &*self.topo;
        let mut cur = self.root;
        let mut best = NONE;

        while let Some(node) = topo.get(cur as usize) {
            if (bits ^ node.prefix).leading_zeros() < u32::from(node.prefix_len) {
                break;
            }

            if node.has_val() {
                best = cur;
            }

            if node.prefix_len == 32 {
                break;
            }

            cur = node.child(bit_v4(bits, node.prefix_len));
        }

        if best == NONE { None } else { Some(best) }
    }

    /// Visits every stored `(Ipv4Net, &V)` in deterministic canonical prefix order.
    pub fn for_each_prefix(&self, mut f: impl FnMut(Ipv4Net, &V)) {
        if self.root == NONE {
            return;
        }

        let mut stack = [NONE; 64];
        let mut sp = stack.get_mut(0).map_or(0usize, |slot| {
            *slot = self.root;
            1usize
        });

        while sp > 0 {
            sp -= 1;
            let Some(&idx) = stack.get(sp) else {
                break;
            };

            let i = idx as usize;
            let Some(node) = self.topo.get(i) else {
                continue;
            };

            if node.has_val()
                && let Some(Some(val)) = self.values.get(i)
                && let Ok(net) = Ipv4Net::new(Ipv4Addr::from_bits(node.prefix), node.prefix_len)
            {
                f(net, val);
            }

            let [left, right] = node.children;
            if right != NONE
                && let Some(slot) = stack.get_mut(sp)
            {
                *slot = right;
                sp += 1;
            }

            if left != NONE
                && let Some(slot) = stack.get_mut(sp)
            {
                *slot = left;
                sp += 1;
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
struct V6Topo {
    prefix: u128,
    children: [u32; 2],
    prefix_len: u8,
    flags: u8,
    _pad: [u8; 6],
}

const _: () = assert!(size_of::<V6Topo>() == 32);

impl V6Topo {
    #[inline]
    const fn free(next_free: u32) -> Self {
        Self {
            prefix: 0,
            children: [next_free, NONE],
            prefix_len: 0,
            flags: 0,
            _pad: [0; 6],
        }
    }

    #[inline]
    const fn in_use(&self) -> bool {
        (self.flags & FLAG_IN_USE) != 0
    }

    #[inline]
    const fn has_val(&self) -> bool {
        (self.flags & FLAG_HAS_VAL) != 0
    }

    #[inline]
    const fn child(&self, branch: usize) -> u32 {
        let [c0, c1] = self.children;
        if branch == 0 { c0 } else { c1 }
    }

    #[inline]
    const fn set_child(&mut self, branch: usize, idx: u32) {
        let [c0, c1] = &mut self.children;
        if branch == 0 {
            *c0 = idx;
        } else {
            *c1 = idx;
        }
    }
}

/// Arena-backed path-compressed binary radix trie for IPv6 Longest-Prefix Match.
///
/// Storing `N` prefixes requires at most `2 * N` nodes in the worst case.
pub struct Ipv6PrefixTrie<'a, V> {
    topo: &'a mut [V6Topo],
    values: &'a mut [Option<V>],
    root: u32,
    free_head: u32,
    active_nodes: usize,
    len: usize,
}

impl<V: fmt::Debug> fmt::Debug for Ipv6PrefixTrie<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ipv6PrefixTrie")
            .field("len", &self.len)
            .field("active_nodes", &self.active_nodes)
            .field("capacity_nodes", &self.topo.len())
            .finish()
    }
}

impl<'a, V> Ipv6PrefixTrie<'a, V> {
    /// Carves a fixed-capacity IPv6 prefix trie inside `arena`.
    /// Leaves `arena` completely unmodified on allocation failure.
    pub fn new_in(arena: &mut Arena<'a>, max_nodes: usize) -> Result<Self, AllocError> {
        let cap = max_nodes.min((NONE - 1) as usize);
        let (chunks, topo_align) = trie_chunk_specs::<V6Topo, V>(cap, arena.base_alignment())?;
        arena.ensure_chunks_fit(&chunks)?;

        let topo = arena.alloc_with_aligned(cap, topo_align, |i| {
            #[allow(clippy::cast_possible_truncation)]
            let next = if i + 1 < cap { (i + 1) as u32 } else { NONE };
            V6Topo::free(next)
        })?;

        let values = arena.alloc_with(cap, |_| None)?;
        let free_head = if cap == 0 { NONE } else { 0 };
        Ok(Self {
            topo,
            values,
            root: NONE,
            free_head,
            active_nodes: 0,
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
    pub const fn active_nodes(&self) -> usize {
        self.active_nodes
    }

    #[must_use]
    #[inline]
    pub const fn node_capacity(&self) -> usize {
        self.topo.len()
    }

    pub fn clear(&mut self) {
        let cap = self.topo.len();
        for (i, slot) in self.topo.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let next = if i + 1 < cap { (i + 1) as u32 } else { NONE };
            *slot = V6Topo::free(next);
        }

        for v in self.values.iter_mut() {
            *v = None;
        }

        self.root = NONE;
        self.free_head = if cap == 0 { NONE } else { 0 };
        self.active_nodes = 0;
        self.len = 0;
    }

    #[inline]
    const fn free_nodes_remaining(&self) -> usize {
        self.topo.len().saturating_sub(self.active_nodes)
    }

    fn alloc_node(
        &mut self,
        prefix: u128,
        prefix_len: u8,
        value: Option<V>,
    ) -> Result<u32, CapError> {
        let idx = self.free_head;
        if idx == NONE {
            return Err(CapError);
        }

        let i = idx as usize;
        let (Some(slot), Some(val_slot)) = (self.topo.get_mut(i), self.values.get_mut(i)) else {
            return Err(CapError);
        };

        invariant!(!slot.in_use());
        let next = slot.children[0];
        let flags = FLAG_IN_USE | if value.is_some() { FLAG_HAS_VAL } else { 0 };

        *slot = V6Topo {
            prefix,
            children: [NONE, NONE],
            prefix_len,
            flags,
            _pad: [0; 6],
        };

        *val_slot = value;
        self.free_head = next;
        self.active_nodes = self.active_nodes.saturating_add(1);
        Ok(idx)
    }

    fn free_node(&mut self, idx: u32) {
        if idx == NONE {
            return;
        }

        let i = idx as usize;
        if let Some(slot) = self.topo.get_mut(i) {
            invariant!(slot.in_use());
            *slot = V6Topo::free(self.free_head);
            if let Some(v) = self.values.get_mut(i) {
                *v = None;
            }

            self.free_head = idx;
            self.active_nodes = self.active_nodes.saturating_sub(1);
        }
    }

    /// Inserts or replaces `net -> value`, returning any previous value for the exact prefix.
    pub fn insert(&mut self, net: Ipv6Net, value: V) -> Result<Option<V>, CapError> {
        let plen = net.prefix_len();
        let prefix = net.addr().to_bits() & mask_v6(plen);

        if self.root == NONE {
            let idx = self.alloc_node(prefix, plen, Some(value))?;
            self.root = idx;
            self.len = self.len.saturating_add(1);
            return Ok(None);
        }

        let mut parent: u32 = NONE;
        let mut parent_branch = 0usize;
        let mut cur = self.root;

        loop {
            let Some(&node_copy) = self.topo.get(cur as usize) else {
                return Err(CapError);
            };

            let cur_prefix = node_copy.prefix;
            let cur_len = node_copy.prefix_len;
            let common = common_prefix_v6(cur_prefix, cur_len, prefix, plen);

            if common == cur_len && common == plen {
                let i = cur as usize;
                let (Some(t), Some(vslot)) = (self.topo.get_mut(i), self.values.get_mut(i)) else {
                    return Err(CapError);
                };

                t.flags |= FLAG_HAS_VAL;
                let prev = vslot.replace(value);
                if prev.is_none() {
                    self.len = self.len.saturating_add(1);
                }

                return Ok(prev);
            }

            if common == cur_len {
                let branch = bit_v6(prefix, cur_len);
                let child = node_copy.child(branch);
                if child == NONE {
                    let leaf = self.alloc_node(prefix, plen, Some(value))?;
                    if let Some(node) = self.topo.get_mut(cur as usize) {
                        node.set_child(branch, leaf);
                    }

                    self.len = self.len.saturating_add(1);
                    return Ok(None);
                }

                parent = cur;
                parent_branch = branch;
                cur = child;
                continue;
            }

            if common == plen {
                let new_idx = self.alloc_node(prefix, plen, Some(value))?;
                let cur_branch = bit_v6(cur_prefix, plen);
                if let Some(node) = self.topo.get_mut(new_idx as usize) {
                    node.set_child(cur_branch, cur);
                }

                self.set_child_or_root(parent, parent_branch, new_idx);
                self.len = self.len.saturating_add(1);
                return Ok(None);
            }

            if self.free_nodes_remaining() < 2 {
                return Err(CapError);
            }

            let split_prefix = prefix & mask_v6(common);
            let split_idx = self.alloc_node(split_prefix, common, None)?;
            let leaf_idx = self.alloc_node(prefix, plen, Some(value))?;
            let cur_branch = bit_v6(cur_prefix, common);
            let leaf_branch = bit_v6(prefix, common);
            invariant!(cur_branch != leaf_branch);

            if let Some(split) = self.topo.get_mut(split_idx as usize) {
                split.set_child(cur_branch, cur);
                split.set_child(leaf_branch, leaf_idx);
            }

            self.set_child_or_root(parent, parent_branch, split_idx);
            self.len = self.len.saturating_add(1);
            return Ok(None);
        }
    }

    #[inline]
    fn set_child_or_root(&mut self, parent: u32, branch: usize, child: u32) {
        if parent == NONE {
            self.root = child;
        } else if let Some(p) = self.topo.get_mut(parent as usize) {
            p.set_child(branch, child);
        }
    }

    /// Removes an exact prefix from the trie, pruning redundant internal nodes.
    pub fn remove(&mut self, net: Ipv6Net) -> Option<V> {
        let plen = net.prefix_len();
        let prefix = net.addr().to_bits() & mask_v6(plen);
        if self.root == NONE {
            return None;
        }

        let mut path: [(u32, usize); 130] = [(NONE, 0); 130];
        let mut depth = 0usize;
        let mut cur = self.root;

        loop {
            let node_copy = *self.topo.get(cur as usize)?;
            let common = common_prefix_v6(node_copy.prefix, node_copy.prefix_len, prefix, plen);
            if common < node_copy.prefix_len {
                return None;
            }

            if node_copy.prefix_len == plen {
                let i = cur as usize;
                let removed = self.values.get_mut(i)?.take()?;
                if let Some(t) = self.topo.get_mut(i) {
                    t.flags &= !FLAG_HAS_VAL;
                }

                self.len = self.len.saturating_sub(1);
                let ancestors = path.get(..depth).unwrap_or(&[]);
                self.prune_upward(cur, ancestors);
                return Some(removed);
            }

            let branch = bit_v6(prefix, node_copy.prefix_len);
            let child = node_copy.child(branch);
            if child == NONE {
                return None;
            }

            if let Some(slot) = path.get_mut(depth) {
                *slot = (cur, branch);
                depth += 1;
            }

            cur = child;
        }
    }

    fn prune_upward(&mut self, mut node_idx: u32, path: &[(u32, usize)]) {
        let mut depth = path.len();
        loop {
            let Some(node) = self.topo.get(node_idx as usize) else {
                return;
            };

            let [c0, c1] = node.children;
            if node.has_val() || (c0 != NONE && c1 != NONE) {
                return;
            }

            let replacement = if c0 == NONE { c1 } else { c0 };
            self.free_node(node_idx);
            if depth == 0 {
                self.root = replacement;
                return;
            }

            depth -= 1;
            let Some(&(parent, branch)) = path.get(depth) else {
                return;
            };

            if let Some(p) = self.topo.get_mut(parent as usize) {
                p.set_child(branch, replacement);
            }

            node_idx = parent;
        }
    }

    #[must_use]
    pub fn get_exact(&self, net: Ipv6Net) -> Option<&V> {
        let plen = net.prefix_len();
        let prefix = net.addr().to_bits() & mask_v6(plen);
        let mut cur = self.root;

        while let Some(node) = self.topo.get(cur as usize) {
            let common = common_prefix_v6(node.prefix, node.prefix_len, prefix, plen);
            if common < node.prefix_len {
                return None;
            }

            if node.prefix_len == plen {
                return self.values.get(cur as usize)?.as_ref();
            }

            cur = node.child(bit_v6(prefix, node.prefix_len));
        }

        None
    }

    #[must_use]
    #[inline]
    pub fn longest_match(&self, ip: Ipv6Addr) -> Option<(Ipv6Net, &V)> {
        let idx = self.longest_match_index(ip)? as usize;
        let node = self.topo.get(idx)?;
        let val = self.values.get(idx)?.as_ref()?;
        let net = Ipv6Net::new(Ipv6Addr::from_bits(node.prefix), node.prefix_len).ok()?;
        Some((net, val))
    }

    #[must_use]
    #[inline]
    pub fn longest_match_mut(&mut self, ip: Ipv6Addr) -> Option<(Ipv6Net, &mut V)> {
        let idx = self.longest_match_index(ip)? as usize;
        let node = self.topo.get(idx)?;
        let net = Ipv6Net::new(Ipv6Addr::from_bits(node.prefix), node.prefix_len).ok()?;
        let val = self.values.get_mut(idx)?.as_mut()?;
        Some((net, val))
    }

    #[must_use]
    #[inline]
    pub fn contains_ip(&self, ip: Ipv6Addr) -> bool {
        self.longest_match_index(ip).is_some()
    }

    #[inline]
    fn longest_match_index(&self, ip: Ipv6Addr) -> Option<u32> {
        let bits = ip.to_bits();
        let topo = &*self.topo;
        let mut cur = self.root;
        let mut best = NONE;

        while let Some(node) = topo.get(cur as usize) {
            if (bits ^ node.prefix).leading_zeros() < u32::from(node.prefix_len) {
                break;
            }

            if node.has_val() {
                best = cur;
            }

            if node.prefix_len == 128 {
                break;
            }

            cur = node.child(bit_v6(bits, node.prefix_len));
        }

        if best == NONE { None } else { Some(best) }
    }

    pub fn for_each_prefix(&self, mut f: impl FnMut(Ipv6Net, &V)) {
        if self.root == NONE {
            return;
        }

        let mut stack = [NONE; 256];
        let mut sp = stack.get_mut(0).map_or(0usize, |slot| {
            *slot = self.root;
            1usize
        });

        while sp > 0 {
            sp -= 1;
            let Some(&idx) = stack.get(sp) else {
                break;
            };

            let i = idx as usize;
            let Some(node) = self.topo.get(i) else {
                continue;
            };

            if node.has_val()
                && let Some(Some(val)) = self.values.get(i)
                && let Ok(net) = Ipv6Net::new(Ipv6Addr::from_bits(node.prefix), node.prefix_len)
            {
                f(net, val);
            }

            let [left, right] = node.children;
            if right != NONE
                && let Some(slot) = stack.get_mut(sp)
            {
                *slot = right;
                sp += 1;
            }

            if left != NONE
                && let Some(slot) = stack.get_mut(sp)
            {
                *slot = left;
                sp += 1;
            }
        }
    }
}

/// Dual-stack IPv4 + IPv6 Longest-Prefix Match table backed by an [`Arena`].
#[derive(Debug)]
pub struct IpPrefixTrie<'a, V> {
    v4: Ipv4PrefixTrie<'a, V>,
    v6: Ipv6PrefixTrie<'a, V>,
}

impl<'a, V> IpPrefixTrie<'a, V> {
    /// Carves a dual-stack IPv4 + IPv6 prefix trie inside `arena`.
    /// Atomic on allocation failure: leaves `arena` completely unmodified if either table fails to fit.
    pub fn new_in(
        arena: &mut Arena<'a>,
        max_v4_nodes: usize,
        max_v6_nodes: usize,
    ) -> Result<Self, AllocError> {
        let cap4 = max_v4_nodes.min((NONE - 1) as usize);
        let cap6 = max_v6_nodes.min((NONE - 1) as usize);
        let base_align = arena.base_alignment();
        let (c4, _) = trie_chunk_specs::<V4Topo, V>(cap4, base_align)?;
        let (c6, _) = trie_chunk_specs::<V6Topo, V>(cap6, base_align)?;
        arena.ensure_chunks_fit(&[c4[0], c4[1], c6[0], c6[1]])?;

        let v4 = Ipv4PrefixTrie::new_in(arena, max_v4_nodes)?;
        let v6 = Ipv6PrefixTrie::new_in(arena, max_v6_nodes)?;
        Ok(Self { v4, v6 })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.v4.len().saturating_add(self.v6.len())
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn v4(&self) -> &Ipv4PrefixTrie<'a, V> {
        &self.v4
    }

    #[must_use]
    #[inline]
    pub const fn v4_mut(&mut self) -> &mut Ipv4PrefixTrie<'a, V> {
        &mut self.v4
    }

    #[must_use]
    #[inline]
    pub const fn v6(&self) -> &Ipv6PrefixTrie<'a, V> {
        &self.v6
    }

    #[must_use]
    #[inline]
    pub const fn v6_mut(&mut self) -> &mut Ipv6PrefixTrie<'a, V> {
        &mut self.v6
    }

    pub fn clear(&mut self) {
        self.v4.clear();
        self.v6.clear();
    }

    pub fn insert(&mut self, net: IpNet, value: V) -> Result<Option<V>, CapError> {
        match net {
            IpNet::V4(n) => self.v4.insert(n, value),
            IpNet::V6(n) => self.v6.insert(n, value),
        }
    }

    pub fn remove(&mut self, net: IpNet) -> Option<V> {
        match net {
            IpNet::V4(n) => self.v4.remove(n),
            IpNet::V6(n) => self.v6.remove(n),
        }
    }

    #[must_use]
    pub fn get_exact(&self, net: IpNet) -> Option<&V> {
        match net {
            IpNet::V4(n) => self.v4.get_exact(n),
            IpNet::V6(n) => self.v6.get_exact(n),
        }
    }

    #[must_use]
    #[inline]
    pub fn longest_match(&self, ip: IpAddr) -> Option<(IpNet, &V)> {
        match ip {
            IpAddr::V4(v4) => self.v4.longest_match(v4).map(|(n, v)| (IpNet::V4(n), v)),
            IpAddr::V6(v6) => self.v6.longest_match(v6).map(|(n, v)| (IpNet::V6(n), v)),
        }
    }

    #[must_use]
    #[inline]
    pub fn longest_match_mut(&mut self, ip: IpAddr) -> Option<(IpNet, &mut V)> {
        match ip {
            IpAddr::V4(v4) => self
                .v4
                .longest_match_mut(v4)
                .map(|(n, v)| (IpNet::V4(n), v)),
            IpAddr::V6(v6) => self
                .v6
                .longest_match_mut(v6)
                .map(|(n, v)| (IpNet::V6(n), v)),
        }
    }

    #[must_use]
    #[inline]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.contains_ip(v4),
            IpAddr::V6(v6) => self.v6.contains_ip(v6),
        }
    }
}

/// Extension trait for carving IP prefix tries directly out of an [`Arena`].
pub trait ArenaNetExt<'a> {
    fn carve_ipv4_trie<V>(&mut self, max_nodes: usize)
    -> Result<Ipv4PrefixTrie<'a, V>, AllocError>;

    fn carve_ipv6_trie<V>(&mut self, max_nodes: usize)
    -> Result<Ipv6PrefixTrie<'a, V>, AllocError>;

    fn carve_ip_trie<V>(
        &mut self,
        max_v4_nodes: usize,
        max_v6_nodes: usize,
    ) -> Result<IpPrefixTrie<'a, V>, AllocError>;
}

impl<'a> ArenaNetExt<'a> for Arena<'a> {
    fn carve_ipv4_trie<V>(
        &mut self,
        max_nodes: usize,
    ) -> Result<Ipv4PrefixTrie<'a, V>, AllocError> {
        Ipv4PrefixTrie::new_in(self, max_nodes)
    }

    fn carve_ipv6_trie<V>(
        &mut self,
        max_nodes: usize,
    ) -> Result<Ipv6PrefixTrie<'a, V>, AllocError> {
        Ipv6PrefixTrie::new_in(self, max_nodes)
    }

    fn carve_ip_trie<V>(
        &mut self,
        max_v4_nodes: usize,
        max_v6_nodes: usize,
    ) -> Result<IpPrefixTrie<'a, V>, AllocError> {
        IpPrefixTrie::new_in(self, max_v4_nodes, max_v6_nodes)
    }
}
