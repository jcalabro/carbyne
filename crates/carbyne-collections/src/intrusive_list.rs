//! 32-bit index-based doubly-linked [`IntrusiveList`] backed by an `Arena` slab (`#![forbid(unsafe_code)]`).
//!
//! Eliminates raw pointers and pointer-provenance issues while guaranteeing `O(1)` push/pop,
//! arbitrary middle removal, and `move_to_front`/`move_to_back` for caches and schedulers.

use core::fmt;
use core::iter::FusedIterator;

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::{FixedVec, FullError};

/// Sentinel indicating the end of a doubly-linked list.
pub const LIST_NONE: u32 = u32::MAX;

/// Internal sentinel stored in `prev` to mark a slot currently on the free list.
const FREE_TAG: u32 = u32::MAX - 1;

/// Maximum supported capacity (`u32::MAX - 2`).
const MAX_LIST_CAP: usize = (u32::MAX - 2) as usize;

#[derive(Debug)]
struct Node<T> {
    prev: u32,
    next: u32,
    value: Option<T>,
}

/// Fixed-capacity index-based doubly-linked list carved from an [`Arena`].
///
/// Every active node is identified by a stable `u32` handle returned on insertion.
pub struct IntrusiveList<'a, T> {
    nodes: FixedVec<'a, Node<T>>,
    head: u32,
    tail: u32,
    free_head: u32,
    len: u32,
    capacity: u32,
}

impl<T> fmt::Debug for IntrusiveList<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrusiveList")
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .field("head", &self.head)
            .field("tail", &self.tail)
            .finish()
    }
}

impl<'a, T> IntrusiveList<'a, T> {
    /// Carves an [`IntrusiveList`] with room for up to `capacity` concurrent nodes.
    #[allow(clippy::cast_possible_truncation)]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize) -> Result<Self, AllocError> {
        if capacity > MAX_LIST_CAP {
            return Err(AllocError::LayoutOverflow);
        }

        let nodes = FixedVec::new_in(arena, capacity)?;
        Ok(Self {
            nodes,
            head: LIST_NONE,
            tail: LIST_NONE,
            free_head: LIST_NONE,
            len: 0,
            capacity: capacity as u32,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity as usize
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

    /// Handle of the front (head) node, or `None` if empty.
    #[must_use]
    #[inline]
    pub const fn head_index(&self) -> Option<u32> {
        if self.head == LIST_NONE {
            None
        } else {
            Some(self.head)
        }
    }

    /// Handle of the back (tail) node, or `None` if empty.
    #[must_use]
    #[inline]
    pub const fn tail_index(&self) -> Option<u32> {
        if self.tail == LIST_NONE {
            None
        } else {
            Some(self.tail)
        }
    }

    /// Borrows the front element.
    #[must_use]
    #[inline]
    pub fn front(&self) -> Option<&T> {
        if self.head == LIST_NONE {
            None
        } else {
            self.get(self.head)
        }
    }

    /// Mutably borrows the front element.
    #[must_use]
    #[inline]
    pub fn front_mut(&mut self) -> Option<&mut T> {
        if self.head == LIST_NONE {
            None
        } else {
            self.get_mut(self.head)
        }
    }

    /// Borrows the back element.
    #[must_use]
    #[inline]
    pub fn back(&self) -> Option<&T> {
        if self.tail == LIST_NONE {
            None
        } else {
            self.get(self.tail)
        }
    }

    /// Mutably borrows the back element.
    #[must_use]
    #[inline]
    pub fn back_mut(&mut self) -> Option<&mut T> {
        if self.tail == LIST_NONE {
            None
        } else {
            self.get_mut(self.tail)
        }
    }

    /// Borrows the element stored at node handle `idx`, or `None` if invalid or freed.
    #[must_use]
    #[inline]
    pub fn get(&self, idx: u32) -> Option<&T> {
        let node = self.nodes.as_slice().get(idx as usize)?;
        if node.prev == FREE_TAG {
            return None;
        }

        node.value.as_ref()
    }

    /// Mutably borrows the element stored at node handle `idx`, or `None` if invalid or freed.
    #[must_use]
    #[inline]
    pub fn get_mut(&mut self, idx: u32) -> Option<&mut T> {
        let node = self.nodes.as_mut_slice().get_mut(idx as usize)?;
        if node.prev == FREE_TAG {
            return None;
        }

        node.value.as_mut()
    }

    #[inline]
    fn alloc_slot(&mut self, value: T) -> Result<u32, FullError<T>> {
        if self.free_head != LIST_NONE {
            let idx = self.free_head;
            if let Some(node) = self.nodes.as_mut_slice().get_mut(idx as usize) {
                invariant!(node.prev == FREE_TAG);
                self.free_head = node.next;
                node.prev = LIST_NONE;
                node.next = LIST_NONE;
                node.value = Some(value);
                return Ok(idx);
            }

            return Err(FullError(value));
        }

        if self.nodes.len() >= self.capacity as usize {
            return Err(FullError(value));
        }

        #[allow(clippy::cast_possible_truncation)]
        let idx = self.nodes.len() as u32;
        if let Err(FullError(node)) = self.nodes.try_push(Node {
            prev: LIST_NONE,
            next: LIST_NONE,
            value: Some(value),
        }) {
            return Err(FullError(node.value.unwrap_or_else(|| {
                invariant!(false);
                loop {
                    core::hint::spin_loop();
                }
            })));
        }

        Ok(idx)
    }

    #[inline]
    fn link_front(&mut self, idx: u32) {
        let old_head = self.head;
        if let Some(node) = self.nodes.as_mut_slice().get_mut(idx as usize) {
            node.prev = LIST_NONE;
            node.next = old_head;
        }

        if old_head == LIST_NONE {
            self.tail = idx;
        } else if let Some(h) = self.nodes.as_mut_slice().get_mut(old_head as usize) {
            h.prev = idx;
        }

        self.head = idx;
    }

    #[inline]
    fn link_back(&mut self, idx: u32) {
        let old_tail = self.tail;
        if let Some(node) = self.nodes.as_mut_slice().get_mut(idx as usize) {
            node.prev = old_tail;
            node.next = LIST_NONE;
        }

        if old_tail == LIST_NONE {
            self.head = idx;
        } else if let Some(t) = self.nodes.as_mut_slice().get_mut(old_tail as usize) {
            t.next = idx;
        }

        self.tail = idx;
    }

    #[inline]
    fn unlink(&mut self, idx: u32) -> bool {
        let (prev, next) = match self.nodes.as_slice().get(idx as usize) {
            Some(n) if n.prev != FREE_TAG => (n.prev, n.next),
            _ => return false,
        };

        if prev == LIST_NONE {
            self.head = next;
        } else if let Some(p) = self.nodes.as_mut_slice().get_mut(prev as usize) {
            p.next = next;
        }

        if next == LIST_NONE {
            self.tail = prev;
        } else if let Some(n) = self.nodes.as_mut_slice().get_mut(next as usize) {
            n.prev = prev;
        }

        true
    }

    /// Inserts `value` at the front of the list, returning its stable node handle.
    #[inline]
    pub fn push_front(&mut self, value: T) -> Result<u32, FullError<T>> {
        let idx = self.alloc_slot(value)?;
        self.link_front(idx);
        self.len += 1;
        invariant!(self.len <= self.capacity);
        Ok(idx)
    }

    /// Inserts `value` at the back of the list, returning its stable node handle.
    #[inline]
    pub fn push_back(&mut self, value: T) -> Result<u32, FullError<T>> {
        let idx = self.alloc_slot(value)?;
        self.link_back(idx);
        self.len += 1;
        invariant!(self.len <= self.capacity);
        Ok(idx)
    }

    /// Removes and returns the front element.
    #[inline]
    pub fn pop_front(&mut self) -> Option<T> {
        if self.head == LIST_NONE {
            return None;
        }

        self.remove(self.head)
    }

    /// Removes and returns the back element.
    #[inline]
    pub fn pop_back(&mut self) -> Option<T> {
        if self.tail == LIST_NONE {
            return None;
        }

        self.remove(self.tail)
    }

    /// Removes and returns the element at `idx`, returning `None` if invalid or already freed.
    #[inline]
    pub fn remove(&mut self, idx: u32) -> Option<T> {
        if !self.unlink(idx) {
            return None;
        }

        let node = self.nodes.as_mut_slice().get_mut(idx as usize)?;
        let val = node.value.take();
        node.prev = FREE_TAG;
        node.next = self.free_head;
        self.free_head = idx;
        invariant!(self.len > 0);
        self.len -= 1;
        val
    }

    /// Moves an active node `idx` to the front of the list in `O(1)`. Returns `false` if invalid.
    #[inline]
    pub fn move_to_front(&mut self, idx: u32) -> bool {
        let Some(node) = self.nodes.as_slice().get(idx as usize) else {
            return false;
        };

        if node.prev == FREE_TAG {
            return false;
        }

        if self.head == idx {
            return true;
        }

        let _ = self.unlink(idx);
        self.link_front(idx);
        true
    }

    /// Moves an active node `idx` to the back of the list in `O(1)`. Returns `false` if invalid.
    #[inline]
    pub fn move_to_back(&mut self, idx: u32) -> bool {
        let Some(node) = self.nodes.as_slice().get(idx as usize) else {
            return false;
        };

        if node.prev == FREE_TAG {
            return false;
        }

        if self.tail == idx {
            return true;
        }

        let _ = self.unlink(idx);
        self.link_back(idx);
        true
    }

    /// Clears all elements and resets the internal node pool.
    #[inline]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.head = LIST_NONE;
        self.tail = LIST_NONE;
        self.free_head = LIST_NONE;
        self.len = 0;
    }

    /// Iterates front-to-back over `&T`.
    #[must_use]
    #[inline]
    pub const fn iter(&self) -> IntrusiveListIter<'_, T> {
        IntrusiveListIter {
            nodes: self.nodes.as_slice(),
            cur: self.head,
            remaining: self.len as usize,
        }
    }

    /// Iterates back-to-front over `&T`.
    #[must_use]
    #[inline]
    pub const fn iter_rev(&self) -> IntrusiveListRevIter<'_, T> {
        IntrusiveListRevIter {
            nodes: self.nodes.as_slice(),
            cur: self.tail,
            remaining: self.len as usize,
        }
    }
}

/// Front-to-back iterator over an [`IntrusiveList`].
pub struct IntrusiveListIter<'a, T> {
    nodes: &'a [Node<T>],
    cur: u32,
    remaining: usize,
}

impl<T> fmt::Debug for IntrusiveListIter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrusiveListIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, T> Iterator for IntrusiveListIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        if self.cur == LIST_NONE {
            return None;
        }

        let node = self.nodes.get(self.cur as usize)?;
        self.cur = node.next;
        self.remaining = self.remaining.saturating_sub(1);
        node.value.as_ref()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T> ExactSizeIterator for IntrusiveListIter<'_, T> {}
impl<T> FusedIterator for IntrusiveListIter<'_, T> {}

impl<'b, T> IntoIterator for &'b IntrusiveList<'_, T> {
    type Item = &'b T;
    type IntoIter = IntrusiveListIter<'b, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Back-to-front iterator over an [`IntrusiveList`].
pub struct IntrusiveListRevIter<'a, T> {
    nodes: &'a [Node<T>],
    cur: u32,
    remaining: usize,
}

impl<T> fmt::Debug for IntrusiveListRevIter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrusiveListRevIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, T> Iterator for IntrusiveListRevIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        if self.cur == LIST_NONE {
            return None;
        }

        let node = self.nodes.get(self.cur as usize)?;
        self.cur = node.prev;
        self.remaining = self.remaining.saturating_sub(1);
        node.value.as_ref()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T> ExactSizeIterator for IntrusiveListRevIter<'_, T> {}
impl<T> FusedIterator for IntrusiveListRevIter<'_, T> {}
