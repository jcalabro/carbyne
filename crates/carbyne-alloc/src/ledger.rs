//! Region ledger behind the `mem-ledger` feature.
//!
//! Each `MemoryMap` owns a fixed table in its own small pre-faulted mapping, so the measured
//! layout and fault counts are not disturbed. Every sub-arena, section, scratch, and pool registers one node; leaf allocations
//! are aggregated on the node they came from. Nodes are plain atomics, so handles stay `Send`
//! and a snapshot can be taken from any thread while the owners keep running.

use core::fmt::{self, Write};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use carbyne_sys::OsError;
use carbyne_sys::os::mem;

/// Regions tracked per `MemoryMap`; later registrations are counted as dropped.
/// Miri pays per byte for every `&Table` retag, so it gets a small table.
const NODE_CAP: usize = if cfg!(miri) { 64 } else { 1024 };
const TAG_BYTES: usize = 48;
const TYPE_BYTES: usize = 96;
const MAX_DEPTH: usize = 16;
const LINE_BYTES: usize = 2048;
const TABLE_ALIGN: usize = 65_536;

const LIVE: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Kind {
    Map = 1,
    Arena = 2,
    Section = 3,
    Scratch = 4,
    Pool = 5,
    Gauge = 6,
}

impl Kind {
    const fn from_u32(raw: u32) -> Self {
        match raw {
            2 => Self::Arena,
            3 => Self::Section,
            4 => Self::Scratch,
            5 => Self::Pool,
            6 => Self::Gauge,
            _ => Self::Map,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Map => "map",
            Self::Arena => "arena",
            Self::Section => "section",
            Self::Scratch => "scratch",
            Self::Pool => "pool",
            Self::Gauge => "gauge",
        }
    }
}

/// All-atomic so that zeroed OS pages are a valid empty table.
struct Node {
    state: AtomicU32,
    kind: AtomicU32,
    parent: AtomicU32,
    capacity: AtomicU32,
    peak_slots: AtomicU32,
    base: AtomicUsize,
    len: AtomicUsize,
    lead_pad: AtomicUsize,
    used: AtomicUsize,
    peak: AtomicUsize,
    alloc_bytes: AtomicUsize,
    pad_bytes: AtomicUsize,
    largest: AtomicUsize,
    slot_bytes: AtomicUsize,
    overhead: AtomicUsize,
    allocs: AtomicU64,
    acquired: AtomicU64,
    released: AtomicU64,
    failed: AtomicU64,
    tag: [AtomicU8; TAG_BYTES],
    type_name: [AtomicU8; TYPE_BYTES],
}

impl Node {
    fn note_cursor(&self, cursor: usize, transient: bool) {
        let extent = cursor.wrapping_sub(self.base.load(Ordering::Relaxed));
        let _ = self.peak.fetch_max(extent, Ordering::Relaxed);
        if !transient {
            let _ = self.used.fetch_max(extent, Ordering::Relaxed);
        }
    }
}

/// Text is stored inline (NUL-padded, cut at a char boundary) so readers never chase a pointer.
fn store_text(dst: &[AtomicU8], text: &str) {
    let mut len = text.len().min(dst.len());
    while !text.is_char_boundary(len) {
        len = len.wrapping_sub(1);
    }

    let padded = text.bytes().take(len).chain(core::iter::repeat(0));
    for (slot, byte) in dst.iter().zip(padded) {
        slot.store(byte, Ordering::Relaxed);
    }
}

/// A concurrent re-tag can tear a read; the valid UTF-8 prefix is returned in that case.
fn load_text<'b>(src: &[AtomicU8], buf: &'b mut [u8]) -> &'b str {
    let mut len = 0usize;
    for (dst, slot) in buf.iter_mut().zip(src) {
        let byte = slot.load(Ordering::Relaxed);
        if byte == 0 {
            break;
        }

        *dst = byte;
        len = len.wrapping_add(1);
    }

    let bytes = buf.get(..len).unwrap_or(&[]);
    match core::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => bytes
            .get(..err.valid_up_to())
            .and_then(|valid| core::str::from_utf8(valid).ok())
            .unwrap_or(""),
    }
}

pub(crate) struct Table {
    next: AtomicU32,
    dropped: AtomicU32,
    nodes: [Node; NODE_CAP],
}

impl Table {
    fn node(&self, id: u32) -> Option<&Node> {
        self.nodes.get(id as usize)
    }

    fn register(
        &self,
        kind: Kind,
        parent: u32,
        base: usize,
        len: usize,
        lead_pad: usize,
    ) -> Option<(u32, &Node)> {
        if self.next.load(Ordering::Relaxed) as usize >= NODE_CAP {
            let _ = self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let Some(node) = self.node(id) else {
            let _ = self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        node.kind.store(kind as u32, Ordering::Relaxed);
        node.parent.store(parent, Ordering::Relaxed);
        node.base.store(base, Ordering::Relaxed);
        node.len.store(len, Ordering::Relaxed);
        node.lead_pad.store(lead_pad, Ordering::Relaxed);
        node.state.store(LIVE, Ordering::Release);
        Some((id, node))
    }
}

const fn table_map_len() -> usize {
    (size_of::<Table>() + TABLE_ALIGN - 1) & !(TABLE_ALIGN - 1)
}

const _: () = assert!(align_of::<Table>() <= 4096);

/// Owns the ledger mapping of one `MemoryMap`.
pub(crate) struct LedgerStore {
    table: Option<NonNull<Table>>,
}

// SAFETY: `LedgerStore` owns its mapping, and `Table` is all atomics.
#[allow(unsafe_code)]
unsafe impl Send for LedgerStore {}

// SAFETY: `&LedgerStore` only hands out `&Table`, which is all atomics.
#[allow(unsafe_code)]
unsafe impl Sync for LedgerStore {}

impl LedgerStore {
    pub(crate) const EMPTY: Self = Self { table: None };

    /// Maps an empty table whose root node covers `[base..base + len]`.
    pub(crate) fn new(base: usize, len: usize) -> Result<Self, OsError> {
        #[cfg(not(miri))]
        let raw = mem::reserve(table_map_len(), mem::MemProt::READ_WRITE)?;

        #[cfg(miri)]
        let raw = mem::miri_map_zeroed(table_map_len(), TABLE_ALIGN)?;

        let store = Self {
            table: Some(raw.cast::<Table>()),
        };

        // Pre-fault the table so registering regions never adds page faults to a measured run.
        #[cfg(not(miri))]
        crate::MemoryMap::prefault_writable(raw, table_map_len())?;

        if let Some(table) = store.table() {
            let _ = table.register(Kind::Map, 0, base, len, 0);
        }

        Ok(store)
    }

    #[allow(unsafe_code)]
    pub(crate) const fn table(&self) -> Option<&Table> {
        match self.table {
            // SAFETY: The mapping is zeroed, page-aligned, at least `size_of::<Table>()` bytes,
            // and stays mapped until `release`. `Table` is all atomics, so zero bytes are valid.
            Some(ptr) => Some(unsafe { ptr.as_ref() }),
            None => None,
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn release(&mut self) {
        let Some(ptr) = self.table.take() else {
            return;
        };

        #[cfg(not(miri))]
        {
            // SAFETY: `&mut self` proves no `&Table` borrow is live; the mapping is owned here.
            let _ = unsafe { mem::unmap(ptr.cast::<u8>(), table_map_len()) };
        }

        #[cfg(miri)]
        {
            // SAFETY: Matches the `(len, align)` passed to `miri_map_zeroed`.
            unsafe { mem::miri_unmap(ptr.cast::<u8>(), table_map_len(), TABLE_ALIGN) };
        }
    }
}

impl Drop for LedgerStore {
    fn drop(&mut self) {
        self.release();
    }
}

/// Ledger position carried by `Arena`, `Scratch`, and `Pool`.
///
/// `root` is the node the handle owns; `cur` is the open section inside it (or `root`).
/// Transient handles (scratch scopes, checkpoints) only raise peaks and never register nodes,
/// which keeps per-tick scopes from filling the table.
#[derive(Clone, Copy)]
pub(crate) struct Track<'a> {
    table: Option<&'a Table>,
    own: Option<&'a Node>,
    cur: Option<&'a Node>,
    own_id: u32,
    cur_id: u32,
    transient: bool,
}

impl<'a> Track<'a> {
    pub(crate) const NONE: Self = Self {
        table: None,
        own: None,
        cur: None,
        own_id: 0,
        cur_id: 0,
        transient: false,
    };

    pub(crate) const fn root(table: Option<&'a Table>) -> Self {
        let node = match table {
            Some(table) => table.nodes.first(),
            None => None,
        };

        Self {
            table,
            own: node,
            cur: node,
            own_id: 0,
            cur_id: 0,
            transient: false,
        }
    }

    const fn at(&self, id: u32, node: &'a Node) -> Self {
        Self {
            table: self.table,
            own: Some(node),
            cur: Some(node),
            own_id: id,
            cur_id: id,
            transient: false,
        }
    }

    #[must_use]
    pub(crate) const fn transient(self) -> Self {
        Self {
            transient: true,
            ..self
        }
    }

    pub(crate) const fn ledger(&self) -> Ledger<'a> {
        Ledger { table: self.table }
    }

    /// Records the bump cursor after a carve.
    pub(crate) fn bumped(&self, cursor: usize) {
        if let Some(node) = self.own {
            node.note_cursor(cursor, self.transient);
        }

        if self.cur_id != self.own_id
            && let Some(node) = self.cur
        {
            node.note_cursor(cursor, self.transient);
        }
    }

    /// Records a leaf allocation of `bytes` preceded by `pad` alignment bytes.
    pub(crate) fn alloc(&self, bytes: usize, pad: usize) {
        if self.transient {
            return;
        }

        if let Some(node) = self.cur {
            let _ = node.allocs.fetch_add(1, Ordering::Relaxed);
            let _ = node.alloc_bytes.fetch_add(bytes, Ordering::Relaxed);
            let _ = node.pad_bytes.fetch_add(pad, Ordering::Relaxed);
            let _ = node.largest.fetch_max(bytes, Ordering::Relaxed);
        }
    }

    fn register_child(
        &self,
        kind: Kind,
        base: usize,
        len: usize,
        pad: usize,
    ) -> Option<(u32, &'a Node)> {
        if self.transient {
            return None;
        }

        let table = self.table?;
        if let Some(parent) = self.cur {
            let _ = parent.pad_bytes.fetch_add(pad, Ordering::Relaxed);
        }

        table.register(kind, self.cur_id, base, len, pad)
    }

    /// Registers a carved child region and returns the position its handle should carry.
    pub(crate) fn child(&self, kind: Kind, base: usize, len: usize, pad: usize) -> Self {
        match self.register_child(kind, base, len, pad) {
            Some((id, node)) => self.at(id, node),
            None => Self::NONE,
        }
    }

    /// Registers a pool spanning `len` bytes, of which `overhead` is free-stack bookkeeping.
    pub(crate) fn child_pool(&self, span: PoolSpan, type_name: &str) -> Self {
        let Some((id, node)) = self.register_child(Kind::Pool, span.base, span.len, span.pad)
        else {
            return Self::NONE;
        };

        node.slot_bytes.store(span.slot_bytes, Ordering::Relaxed);
        node.capacity.store(span.capacity, Ordering::Relaxed);
        node.overhead.store(span.overhead, Ordering::Relaxed);
        store_text(&node.type_name, type_name);

        self.at(id, node)
    }

    /// Registers a gauge for `capacity` slots the caller is about to carve at `cursor`.
    pub(crate) fn gauge(&self, tag: &str, cursor: usize, slot_bytes: usize, capacity: u32) -> Self {
        let len = slot_bytes.saturating_mul(capacity as usize);
        let Some((id, node)) = self.register_child(Kind::Gauge, cursor, len, 0) else {
            return Self::NONE;
        };

        node.slot_bytes.store(slot_bytes, Ordering::Relaxed);
        node.capacity.store(capacity, Ordering::Relaxed);
        store_text(&node.tag, tag);

        self.at(id, node)
    }

    pub(crate) fn gauge_observe(&self, in_use: u32) {
        if let Some(node) = self.own {
            let _ = node.peak_slots.fetch_max(in_use, Ordering::Relaxed);
        }
    }

    /// Opens a section at `cursor`; allocations and carves that follow are attributed to it.
    pub(crate) fn section(&mut self, tag: &str, cursor: usize) {
        if self.transient {
            return;
        }

        let Some(table) = self.table else {
            return;
        };

        if let Some((id, node)) = table.register(Kind::Section, self.own_id, cursor, 0, 0) {
            store_text(&node.tag, tag);
            self.cur = Some(node);
            self.cur_id = id;
        } else {
            self.cur = self.own;
            self.cur_id = self.own_id;
        }
    }

    pub(crate) fn set_tag(&self, tag: &str) {
        if self.transient {
            return;
        }

        if let Some(node) = self.own {
            store_text(&node.tag, tag);
        }
    }

    /// `bump_next` only advances when the free stack is empty, so it equals peak slots in use.
    pub(crate) fn pool_acquired(&self, count: usize, bump_next: u32) {
        if let Some(node) = self.own {
            let _ = node.acquired.fetch_add(count as u64, Ordering::Relaxed);
            let _ = node.peak_slots.fetch_max(bump_next, Ordering::Relaxed);
        }
    }

    pub(crate) fn pool_released(&self, count: usize) {
        if let Some(node) = self.own {
            let _ = node.released.fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn pool_failed(&self, count: usize) {
        if let Some(node) = self.own {
            let _ = node.failed.fetch_add(count as u64, Ordering::Relaxed);
        }
    }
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
pub struct Gauge<'a>(Track<'a>);

impl fmt::Debug for Gauge<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gauge").finish_non_exhaustive()
    }
}

impl<'a> Gauge<'a> {
    /// Gauge that records nothing.
    pub const NONE: Self = Self(Track::NONE);

    pub(crate) const fn new(track: Track<'a>) -> Self {
        Self(track)
    }

    /// Records that `in_use` slots are held right now; the ledger keeps the maximum.
    #[inline]
    pub fn observe(&self, in_use: u32) {
        self.0.gauge_observe(in_use);
    }

    /// Records `count` acquisitions that found the pool exhausted.
    #[inline]
    pub fn failed(&self, count: usize) {
        self.0.pool_failed(count);
    }
}

struct LineBuf {
    buf: [u8; LINE_BYTES],
    len: usize,
    overflowed: bool,
}

impl Write for LineBuf {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.wrapping_add(text.len());
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            self.overflowed = true;
            return Err(fmt::Error);
        };

        dst.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn write_json_str(out: &mut LineBuf, text: &str) -> fmt::Result {
    for ch in text.chars() {
        match ch {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            ch if (ch as u32) < 0x20 => write!(out, "\\u{:04x}", ch as u32)?,
            ch => out.write_char(ch)?,
        }
    }

    Ok(())
}

/// Read-only handle for writing snapshots of one `MemoryMap`'s ledger.
///
/// Always present so callers need no `cfg`; without the `mem-ledger` feature it is zero-sized
/// and writes nothing.
#[derive(Clone, Copy)]
pub struct Ledger<'a> {
    table: Option<&'a Table>,
}

impl fmt::Debug for Ledger<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ledger")
            .field("enabled", &self.is_enabled())
            .finish_non_exhaustive()
    }
}

impl Ledger<'_> {
    /// `true` when this handle is backed by a live table.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.table.is_some()
    }

    /// Writes one JSON object per region, each as a single `emit` call ending in `\n`.
    ///
    /// `map`, `seq`, and `t_ns` are echoed on every line so lines stay self-describing.
    pub fn write_jsonl(&self, map: &str, seq: u64, t_ns: u64, emit: &mut dyn FnMut(&[u8])) {
        let Some(table) = self.table else {
            return;
        };

        let stamp = Stamp { map, seq, t_ns };
        let count = (table.next.load(Ordering::Relaxed) as usize).min(NODE_CAP);
        for (id, node) in table.nodes.iter().enumerate().take(count) {
            if node.state.load(Ordering::Acquire) != LIVE {
                continue;
            }

            let mut line = LineBuf {
                buf: [0; LINE_BYTES],
                len: 0,
                overflowed: false,
            };

            // `id < NODE_CAP` fits `u32`.
            #[allow(clippy::cast_possible_truncation)]
            let wrote = write_region(&mut line, table, id as u32, node, &stamp, count);
            if wrote.is_ok()
                && !line.overflowed
                && let Some(bytes) = line.buf.get(..line.len)
            {
                emit(bytes);
            }
        }
    }
}

struct Stamp<'s> {
    map: &'s str,
    seq: u64,
    t_ns: u64,
}

fn write_path(out: &mut LineBuf, table: &Table, id: u32) -> fmt::Result {
    let mut chain = [0u32; MAX_DEPTH];
    let mut depth = 0usize;
    let mut cur = id;
    while let Some(slot) = chain.get_mut(depth) {
        *slot = cur;
        depth = depth.wrapping_add(1);
        if cur == 0 {
            break;
        }

        cur = table
            .node(cur)
            .map_or(0, |node| node.parent.load(Ordering::Relaxed));
    }

    for (pos, &node_id) in chain.iter().take(depth).rev().enumerate() {
        if pos > 0 {
            out.write_char('/')?;
        }

        let Some(node) = table.node(node_id) else {
            continue;
        };

        let mut tag_buf = [0u8; TAG_BYTES];
        let tag = load_text(&node.tag, &mut tag_buf);
        if tag.is_empty() {
            let kind = Kind::from_u32(node.kind.load(Ordering::Relaxed));
            write!(out, "{}#{node_id}", kind.name())?;
        } else {
            write_json_str(out, tag)?;
        }
    }

    Ok(())
}

fn write_region(
    out: &mut LineBuf,
    table: &Table,
    id: u32,
    node: &Node,
    stamp: &Stamp<'_>,
    regions: usize,
) -> fmt::Result {
    let kind = Kind::from_u32(node.kind.load(Ordering::Relaxed));
    let root_base = table
        .node(0)
        .map_or(0, |root| root.base.load(Ordering::Relaxed));
    let peak = node.peak.load(Ordering::Relaxed);
    let used = node.used.load(Ordering::Relaxed);
    let slot_bytes = node.slot_bytes.load(Ordering::Relaxed);
    let capacity = node.capacity.load(Ordering::Relaxed) as usize;
    let peak_slots = (node.peak_slots.load(Ordering::Relaxed) as usize).min(capacity);

    // A section has no fixed size; its extent is how far the cursor moved while it was open.
    let len = match kind {
        Kind::Section => used,
        _ => node.len.load(Ordering::Relaxed),
    };

    let (used, peak, unused, util_pct) = match kind {
        Kind::Pool | Kind::Gauge => {
            let peak_bytes = peak_slots.wrapping_mul(slot_bytes);
            let idle = (capacity - peak_slots).wrapping_mul(slot_bytes);
            let pct = (peak_slots * 100).checked_div(capacity).unwrap_or(100);
            (peak_bytes, peak_bytes, idle, pct)
        }
        Kind::Map | Kind::Arena | Kind::Section | Kind::Scratch => {
            let pct = peak
                .checked_mul(100)
                .and_then(|scaled| scaled.checked_div(len))
                .unwrap_or(100);
            (used, peak, len.saturating_sub(peak.min(len)), pct.min(100))
        }
    };

    out.write_str("{\"rec\":\"region\",\"map\":\"")?;
    write_json_str(out, stamp.map)?;
    write!(
        out,
        "\",\"seq\":{},\"t_ns\":{},\"id\":{id},\"parent\":{},\"kind\":\"{}\",\"path\":\"",
        stamp.seq,
        stamp.t_ns,
        node.parent.load(Ordering::Relaxed),
        kind.name(),
    )?;
    write_path(out, table, id)?;
    write!(
        out,
        "\",\"offset\":{},\"len_bytes\":{len},\"lead_pad_bytes\":{},\"used_bytes\":{used},\
         \"peak_bytes\":{peak},\"unused_bytes\":{unused},\"peak_util_pct\":{util_pct},\
         \"allocs\":{},\"alloc_bytes\":{},\"pad_bytes\":{},\"largest_alloc_bytes\":{}",
        node.base.load(Ordering::Relaxed).wrapping_sub(root_base),
        node.lead_pad.load(Ordering::Relaxed),
        node.allocs.load(Ordering::Relaxed),
        node.alloc_bytes.load(Ordering::Relaxed),
        node.pad_bytes.load(Ordering::Relaxed),
        node.largest.load(Ordering::Relaxed),
    )?;

    match kind {
        Kind::Pool => {
            let acquired = node.acquired.load(Ordering::Relaxed);
            let released = node.released.load(Ordering::Relaxed);
            let mut type_buf = [0u8; TYPE_BYTES];
            out.write_str(",\"type\":\"")?;
            write_json_str(out, load_text(&node.type_name, &mut type_buf))?;
            write!(
                out,
                "\",\"slot_bytes\":{slot_bytes},\"capacity\":{capacity},\"overhead_bytes\":{},\
                 \"in_use\":{},\"peak_in_use\":{peak_slots},\"acquires\":{acquired},\
                 \"failed_acquires\":{}",
                node.overhead.load(Ordering::Relaxed),
                acquired.saturating_sub(released),
                node.failed.load(Ordering::Relaxed),
            )?;
        }
        Kind::Gauge => {
            write!(
                out,
                ",\"slot_bytes\":{slot_bytes},\"capacity\":{capacity},\"peak_in_use\":{peak_slots},\
                 \"failed_acquires\":{}",
                node.failed.load(Ordering::Relaxed),
            )?;
        }
        Kind::Map => {
            write!(
                out,
                ",\"regions\":{regions},\"dropped_regions\":{}",
                table.dropped.load(Ordering::Relaxed),
            )?;
        }
        Kind::Arena | Kind::Section | Kind::Scratch => {}
    }

    out.write_str("}\n")
}
