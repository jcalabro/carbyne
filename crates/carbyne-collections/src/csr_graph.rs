//! Compressed Sparse Row immutable graph [`CsrGraph`] (`#![forbid(unsafe_code)]`).
//!
//! Stores directed or undirected graphs in compact contiguous `offsets`, `targets`, and optional
//! `weights` slices carved from an [`Arena`], with `O(1)` neighbor slices, BFS, DFS, Kahn
//! topological sort, and graph transposition.

use core::fmt;

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_sys::invariant;

pub use carbyne_math::TopoError;

use crate::{BitSet, FixedVec, RingBuf};

/// Error returned while building a [`CsrGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CsrError {
    /// Arena or scratch allocation failed.
    Alloc(AllocError),

    /// An edge referenced a node index `>= num_nodes`.
    NodeOutOfBounds,
}

impl From<AllocError> for CsrError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl fmt::Display for CsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alloc(e) => write!(f, "CSR graph allocation failed: {e}"),
            Self::NodeOutOfBounds => f.write_str("CSR graph edge references node >= num_nodes"),
        }
    }
}

impl core::error::Error for CsrError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            Self::NodeOutOfBounds => None,
        }
    }
}

/// Immutable Compressed Sparse Row graph carved from an [`Arena`].
pub struct CsrGraph<'a, E = ()> {
    offsets: &'a [u32],
    targets: &'a [u32],
    weights: &'a [E],
}

impl<E> fmt::Debug for CsrGraph<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsrGraph")
            .field("num_nodes", &self.num_nodes())
            .field("num_edges", &self.num_edges())
            .finish()
    }
}

impl<'a> CsrGraph<'a, ()> {
    /// Builds an unweighted directed [`CsrGraph`] from `(src, dst)` edges in two linear passes.
    #[allow(clippy::cast_possible_truncation)]
    pub fn from_unweighted_edges_in(
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        num_nodes: u32,
        edges: &[(u32, u32)],
    ) -> Result<Self, CsrError> {
        let n = num_nodes as usize;
        let m = edges.len();
        if m > u32::MAX as usize {
            return Err(CsrError::Alloc(AllocError::LayoutOverflow));
        }

        let offsets_len = n.checked_add(1).ok_or(AllocError::LayoutOverflow)?;
        for &(u, v) in edges {
            if u >= num_nodes || v >= num_nodes {
                return Err(CsrError::NodeOutOfBounds);
            }
        }

        let mut sc = scratch.checkpoint();
        let cursors = sc.alloc_zeroed::<u32>(n)?;

        let offsets_bytes = offsets_len
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        let targets_bytes = m
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        arena.ensure_chunks_fit(&[
            (offsets_bytes, Align::of::<u32>()),
            (targets_bytes, Align::of::<u32>()),
        ])?;

        let offsets = arena.alloc_zeroed::<u32>(offsets_len)?;
        for &(u, _) in edges {
            if let Some(slot) = offsets.get_mut(u as usize + 1) {
                *slot += 1;
            }
        }

        let mut acc = 0u32;
        for slot in offsets.iter_mut() {
            acc += *slot;
            *slot = acc;
        }

        invariant!(acc as usize == m);

        if let Some(src_prefix) = offsets.get(..n) {
            cursors.copy_from_slice(src_prefix);
        }

        let targets = arena.alloc_zeroed::<u32>(m)?;
        let weights = arena.alloc_copied::<()>(m, ())?;
        for &(u, v) in edges {
            if let Some(cur) = cursors.get_mut(u as usize) {
                let pos = *cur as usize;
                *cur += 1;
                if let Some(t) = targets.get_mut(pos) {
                    *t = v;
                }
            }
        }

        Ok(Self {
            offsets,
            targets,
            weights,
        })
    }
}

impl<'a, E: Copy> CsrGraph<'a, E> {
    /// Builds a weighted directed [`CsrGraph`] from `(src, dst, weight)` edges in two linear passes.
    #[allow(clippy::cast_possible_truncation)]
    pub fn from_edges_in(
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        num_nodes: u32,
        edges: &[(u32, u32, E)],
    ) -> Result<Self, CsrError> {
        let n = num_nodes as usize;
        let m = edges.len();
        if m > u32::MAX as usize {
            return Err(CsrError::Alloc(AllocError::LayoutOverflow));
        }

        let offsets_len = n.checked_add(1).ok_or(AllocError::LayoutOverflow)?;
        for &(u, v, _) in edges {
            if u >= num_nodes || v >= num_nodes {
                return Err(CsrError::NodeOutOfBounds);
            }
        }

        let mut sc = scratch.checkpoint();
        let cursors = sc.alloc_zeroed::<u32>(n)?;

        let offsets_bytes = offsets_len
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        let targets_bytes = m
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        let weights_bytes = if edges.is_empty() {
            0
        } else {
            m.checked_mul(size_of::<E>())
                .ok_or(AllocError::LayoutOverflow)?
        };

        arena.ensure_chunks_fit(&[
            (offsets_bytes, Align::of::<u32>()),
            (targets_bytes, Align::of::<u32>()),
            (weights_bytes, Align::of::<E>()),
        ])?;

        let offsets = arena.alloc_zeroed::<u32>(offsets_len)?;
        for &(u, _, _) in edges {
            if let Some(slot) = offsets.get_mut(u as usize + 1) {
                *slot += 1;
            }
        }

        let mut acc = 0u32;
        for slot in offsets.iter_mut() {
            acc += *slot;
            *slot = acc;
        }

        invariant!(acc as usize == m);

        if let Some(src_prefix) = offsets.get(..n) {
            cursors.copy_from_slice(src_prefix);
        }

        let targets = arena.alloc_zeroed::<u32>(m)?;
        let weights: &'a [E] = if let Some(&(_, _, first_w)) = edges.first() {
            let w_buf = arena.alloc_copied(m, first_w)?;
            for &(u, v, w) in edges {
                if let Some(cur) = cursors.get_mut(u as usize) {
                    let pos = *cur as usize;
                    *cur += 1;
                    if let Some(t) = targets.get_mut(pos) {
                        *t = v;
                    }

                    if let Some(ws) = w_buf.get_mut(pos) {
                        *ws = w;
                    }
                }
            }

            w_buf
        } else {
            &[]
        };

        Ok(Self {
            offsets,
            targets,
            weights,
        })
    }

    /// Builds the transposed (reversed-edge) graph in `arena` using `scratch`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn transpose_in(
        &self,
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
    ) -> Result<Self, AllocError> {
        let n = self.num_nodes();
        let m = self.num_edges();
        let offsets = arena.alloc_zeroed::<u32>(n + 1)?;

        for &v in self.targets {
            if let Some(slot) = offsets.get_mut(v as usize + 1) {
                *slot += 1;
            }
        }

        let mut acc = 0u32;
        for slot in offsets.iter_mut() {
            acc += *slot;
            *slot = acc;
        }

        invariant!(acc as usize == m);

        let mut sc = scratch.checkpoint();
        let cursors = sc.alloc_zeroed::<u32>(n)?;
        if let Some(prefix) = offsets.get(..n) {
            cursors.copy_from_slice(prefix);
        }

        let targets = arena.alloc_zeroed::<u32>(m)?;
        let weights: &'a [E] = if let Some(&first_w) = self.weights.first() {
            let w_buf = arena.alloc_copied(m, first_w)?;
            for u in 0..n {
                let (nbrs, wts) = self.weighted_neighbors(u as u32);
                for (&v, &w) in nbrs.iter().zip(wts.iter()) {
                    if let Some(cur) = cursors.get_mut(v as usize) {
                        let pos = *cur as usize;
                        *cur += 1;
                        if let Some(t) = targets.get_mut(pos) {
                            *t = u as u32;
                        }

                        if let Some(ws) = w_buf.get_mut(pos) {
                            *ws = w;
                        }
                    }
                }
            }

            w_buf
        } else {
            &[]
        };

        Ok(Self {
            offsets,
            targets,
            weights,
        })
    }
}

impl<E> CsrGraph<'_, E> {
    /// Number of vertices in the graph.
    #[must_use]
    #[inline]
    pub const fn num_nodes(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// Number of directed edges in the graph.
    #[must_use]
    #[inline]
    pub const fn num_edges(&self) -> usize {
        self.targets.len()
    }

    /// Out-degree of vertex `u` (`0` if `u >= num_nodes`).
    #[must_use]
    #[inline]
    pub fn degree(&self, u: u32) -> usize {
        let i = u as usize;
        match (self.offsets.get(i), self.offsets.get(i + 1)) {
            (Some(&a), Some(&b)) => (b - a) as usize,
            _ => 0,
        }
    }

    /// Contiguous slice of outgoing neighbor vertex IDs for `u` (empty if `u >= num_nodes`).
    #[must_use]
    #[inline]
    pub fn neighbors(&self, u: u32) -> &[u32] {
        let i = u as usize;
        match (self.offsets.get(i), self.offsets.get(i + 1)) {
            (Some(&a), Some(&b)) => self.targets.get(a as usize..b as usize).unwrap_or(&[]),
            _ => &[],
        }
    }

    /// Contiguous `(neighbors, weights)` slices for vertex `u`.
    #[must_use]
    #[inline]
    pub fn weighted_neighbors(&self, u: u32) -> (&[u32], &[E]) {
        let i = u as usize;
        match (self.offsets.get(i), self.offsets.get(i + 1)) {
            (Some(&a), Some(&b)) => (
                self.targets.get(a as usize..b as usize).unwrap_or(&[]),
                self.weights.get(a as usize..b as usize).unwrap_or(&[]),
            ),
            _ => (&[], &[]),
        }
    }

    /// Breadth-first search from `start`, invoking `visit(node, distance)` in non-decreasing
    /// hop-distance order. Returns the number of reachable vertices visited.
    pub fn bfs<F>(
        &self,
        start: u32,
        scratch: &mut Arena<'_>,
        mut visit: F,
    ) -> Result<usize, AllocError>
    where
        F: FnMut(u32, u32),
    {
        let n = self.num_nodes();
        if (start as usize) >= n {
            return Ok(0);
        }

        let mut sc = scratch.checkpoint();
        let mut visited = BitSet::new_in(&mut sc, n)?;
        let mut queue = RingBuf::<(u32, u32)>::new_in(&mut sc, n)?;

        let _ = visited.set(start as usize);
        let _ = queue.try_push((start, 0));
        let mut count = 0usize;

        while let Some((u, dist)) = queue.pop() {
            visit(u, dist);
            count += 1;
            for &v in self.neighbors(u) {
                if !visited.contains(v as usize) {
                    let _ = visited.set(v as usize);
                    let _ = queue.try_push((v, dist + 1));
                }
            }
        }

        Ok(count)
    }

    /// Iterative depth-first search from `start`, invoking `visit(node)` in pre-order.
    /// Returns the number of reachable vertices visited.
    pub fn dfs<F>(
        &self,
        start: u32,
        scratch: &mut Arena<'_>,
        mut visit: F,
    ) -> Result<usize, AllocError>
    where
        F: FnMut(u32),
    {
        let n = self.num_nodes();
        if (start as usize) >= n {
            return Ok(0);
        }

        let mut sc = scratch.checkpoint();
        let mut visited = BitSet::new_in(&mut sc, n)?;
        let mut stack = FixedVec::<u32>::new_in(&mut sc, n)?;

        let _ = visited.set(start as usize);
        let _ = stack.try_push(start);
        let mut count = 0usize;

        while let Some(u) = stack.pop() {
            visit(u);
            count += 1;
            for &v in self.neighbors(u).iter().rev() {
                if !visited.contains(v as usize) {
                    let _ = visited.set(v as usize);
                    let _ = stack.try_push(v);
                }
            }
        }

        Ok(count)
    }

    /// Computes a deterministic Kahn topological ordering of all vertices into `out[..num_nodes]`.
    ///
    /// Returns `Ok(num_nodes)` if acyclic, or `Err(TopoError::Cycle)` if the graph contains a cycle.
    pub fn topological_sort(
        &self,
        scratch: &mut Arena<'_>,
        out: &mut [u32],
    ) -> Result<usize, TopoError> {
        let n = self.num_nodes();
        let Some(dst) = out.get_mut(..n) else {
            return Err(TopoError::OutputTooSmall);
        };

        if n == 0 {
            return Ok(0);
        }

        carbyne_math::topo_sort_in(self.offsets, self.targets, dst, scratch)?;
        Ok(n)
    }
}
