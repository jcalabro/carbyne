//! Zero-sized stand-ins used without the `mem-ledger` feature.
//!
//! Signatures mirror `ledger.rs` so the allocators carry no `cfg`; every call compiles away.

// Constness must match `ledger.rs`, where these bodies touch atomics.
#![allow(
    dead_code,
    clippy::missing_const_for_fn,
    clippy::needless_pass_by_ref_mut,
    clippy::trivially_copy_pass_by_ref,
    clippy::unnecessary_wraps,
    clippy::unused_self
)]

use core::fmt;
use core::marker::PhantomData;

use carbyne_sys::OsError;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    Arena,
    Scratch,
}

pub(crate) struct Table;

pub(crate) struct LedgerStore;

impl LedgerStore {
    pub(crate) const EMPTY: Self = Self;

    pub(crate) fn new(_base: usize, _len: usize) -> Result<Self, OsError> {
        Ok(Self)
    }

    pub(crate) const fn table(&self) -> Option<&Table> {
        None
    }

    pub(crate) fn release(&mut self) {}
}

#[derive(Clone, Copy)]
pub(crate) struct Track<'a>(PhantomData<&'a ()>);

const _: () = assert!(size_of::<Track<'static>>() == 0);
const _: () = assert!(size_of::<LedgerStore>() == 0);
const _: () = assert!(size_of::<Ledger<'static>>() == 0);

impl<'a> Track<'a> {
    pub(crate) const NONE: Self = Self(PhantomData);

    pub(crate) const fn root(_table: Option<&'a Table>) -> Self {
        Self::NONE
    }

    #[must_use]
    pub(crate) const fn transient(self) -> Self {
        self
    }

    pub(crate) const fn ledger(&self) -> Ledger<'a> {
        Ledger(PhantomData)
    }

    #[inline]
    pub(crate) fn bumped(&self, _cursor: usize) {}

    #[inline]
    pub(crate) fn alloc(&self, _bytes: usize, _pad: usize) {}

    #[inline]
    pub(crate) fn child(&self, _kind: Kind, _base: usize, _len: usize, _pad: usize) -> Self {
        Self::NONE
    }

    #[inline]
    pub(crate) fn child_pool(&self, _span: PoolSpan, _type_name: &str) -> Self {
        Self::NONE
    }

    #[inline]
    pub(crate) fn gauge(&self, _tag: &str, _cursor: usize, _slot_bytes: usize, _cap: u32) -> Self {
        Self::NONE
    }

    #[inline]
    pub(crate) fn section(&mut self, _tag: &str, _cursor: usize) {}

    #[inline]
    pub(crate) fn set_tag(&self, _tag: &str) {}

    #[inline]
    pub(crate) fn pool_acquired(&self, _count: usize, _bump_next: u32) {}

    #[inline]
    pub(crate) fn pool_released(&self, _count: usize) {}

    #[inline]
    pub(crate) fn pool_failed(&self, _count: usize) {}
}

#[derive(Clone, Copy)]
pub(crate) struct PoolSpan {
    pub(crate) base: usize,
    pub(crate) len: usize,
    pub(crate) pad: usize,
    pub(crate) slot_bytes: usize,
    pub(crate) capacity: u32,
    pub(crate) overhead: usize,
}

/// Peak-use gauge for a hand-rolled pool or slab (one that does not use `Pool`).
///
/// Created by `Arena::gauge` just before the caller carves its slots. Zero-sized and inert
/// without the `mem-ledger` feature.
#[derive(Clone, Copy)]
pub struct Gauge<'a>(PhantomData<&'a ()>);

const _: () = assert!(size_of::<Gauge<'static>>() == 0);

impl fmt::Debug for Gauge<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gauge").finish_non_exhaustive()
    }
}

impl<'a> Gauge<'a> {
    /// Gauge that records nothing.
    pub const NONE: Self = Self(PhantomData);

    pub(crate) const fn new(_track: Track<'a>) -> Self {
        Self::NONE
    }

    /// Records that `in_use` slots are held right now; the ledger keeps the maximum.
    #[inline]
    pub fn observe(&self, _in_use: u32) {}

    /// Records `count` acquisitions that found the pool exhausted.
    #[inline]
    pub fn failed(&self, _count: usize) {}
}

/// Read-only handle for writing snapshots of one `MemoryMap`'s ledger.
///
/// Always present so callers need no `cfg`; without the `mem-ledger` feature it is zero-sized
/// and writes nothing.
#[derive(Clone, Copy)]
pub struct Ledger<'a>(PhantomData<&'a ()>);

impl fmt::Debug for Ledger<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ledger")
            .field("enabled", &false)
            .finish_non_exhaustive()
    }
}

impl Ledger<'_> {
    /// `true` when this handle is backed by a live table.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        false
    }

    /// Writes one JSON object per region, each as a single `emit` call ending in `\n`.
    ///
    /// `map`, `seq`, and `t_ns` are echoed on every line so lines stay self-describing.
    pub fn write_jsonl(&self, _map: &str, _seq: u64, _t_ns: u64, _emit: &mut dyn FnMut(&[u8])) {}
}
